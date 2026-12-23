//! Whole-list reads behind the public pages and search.
//!
//! These answer for many resources in one statement, so a page's query count
//! does not grow with the number of registries or routes it shows.

use super::*;

use std::collections::BTreeMap;

/// Registries named in one search statement.
///
/// Identities are written into the statement rather than bound, because
/// Durable Object SQLite accepts at most 100 bound parameters.
const SEARCH_REGISTRY_CHUNK: usize = 500;

impl Database {
    /// Returns every registry's index state, name, and description by registry.
    ///
    /// Only the fields a listing shows are loaded; the README, errors, and
    /// support policy are left empty.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_listing_statuses(&self) -> Result<BTreeMap<i64, IndexStatus>> {
        self.backend
            .query(
                "SELECT registry_id, state, name, description, last_indexed_commit, indexed_at,
                        generation, content_digest
                 FROM registry_index",
                &[],
            )
            .await?
            .iter()
            .map(|row| {
                let status = IndexStatus {
                    state: row.get(1)?,
                    error: None,
                    last_indexed_commit: row.get(4)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    readme: None,
                    support: None,
                    indexed_at: row.get(5)?,
                    generation: row.get(6)?,
                    content_digest: row.get(7)?,
                };
                Ok((row.get(0)?, status))
            })
            .collect()
    }

    /// Finds packages by case-insensitive name or description text.
    ///
    /// Only `registry_ids` are searched, so the caller decides visibility before
    /// anything is read. Exact names come first, then name prefixes, other name
    /// matches, and description matches; at most `limit` packages are returned.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn search_packages(
        &self,
        registry_ids: &[i64],
        text: &str,
        limit: u32,
    ) -> Result<Vec<PackageSearchHit>> {
        let exact = text.to_lowercase();
        let literal = exact
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let prefix = format!("{literal}%");
        let anywhere = format!("%{literal}%");

        let mut ranked = Vec::new();
        for chunk in registry_ids.chunks(SEARCH_REGISTRY_CHUNK) {
            let ids = chunk
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let rows = self
                .backend
                .query(
                    &format!(
                        "SELECT found.registry_id, found.name, found.description, found.match_rank
                         FROM (SELECT p.registry_id, p.name, p.description,
                                 CASE WHEN lower(p.name) = ?1 THEN 0
                                      WHEN lower(p.name) LIKE ?2 ESCAPE '!' THEN 1
                                      WHEN lower(p.name) LIKE ?3 ESCAPE '!' THEN 2
                                      ELSE 3 END AS match_rank
                               FROM packages p
                               WHERE p.registry_id IN ({ids})
                                 AND (lower(p.name) LIKE ?3 ESCAPE '!'
                                      OR lower(p.description) LIKE ?3 ESCAPE '!')) found
                         ORDER BY found.match_rank, found.name, found.registry_id
                         LIMIT ?4"
                    ),
                    &vals![exact, prefix, anywhere, i64::from(limit)],
                )
                .await?;
            for row in &rows {
                let hit = PackageSearchHit {
                    registry_id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                };
                ranked.push((row.get::<i64>(3)?, hit));
            }
        }

        // Each chunk is ordered on its own, so merge before applying the limit.
        ranked.sort_by(|(left_rank, left), (right_rank, right)| {
            (left_rank, &left.name, left.registry_id).cmp(&(
                right_rank,
                &right.name,
                right.registry_id,
            ))
        });
        ranked.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(ranked.into_iter().map(|(_, hit)| hit).collect())
    }

    /// Returns the current configuration of every route of one surface by route.
    ///
    /// Routes without a recorded observation are omitted, matching
    /// [`Database::route_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted JSON.
    pub async fn surface_route_specs(
        &self,
        surface: SurfaceTarget,
    ) -> Result<BTreeMap<String, RouteSpec>> {
        let (registry_id, cache_id) = surface.ids();
        self.backend
            .query(
                "SELECT r.id, c.canonical_configuration_json
                   FROM routes r
                   JOIN route_heads h ON h.route_id = r.id
                   JOIN route_configurations c
                     ON c.route_id = h.route_id
                    AND c.configuration_generation = h.configuration_generation
                    AND c.configuration_digest = h.configuration_digest
                   JOIN route_observations o
                     ON o.route_id = h.route_id
                    AND o.configuration_generation = h.configuration_generation
                    AND o.configuration_digest = h.configuration_digest
                  WHERE r.registry_id = ?1 OR r.cache_id = ?2",
                &vals![registry_id, cache_id],
            )
            .await?
            .iter()
            .map(|row| {
                let canonical: String = row.get(1)?;
                let spec = serde_json::from_str(&canonical)
                    .context("decoding current route configuration")?;
                Ok((row.get(0)?, spec))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn add_package(db: &Database, registry_id: i64, name: &str, description: &str) {
        db.backend
            .execute(
                "INSERT INTO packages(registry_id, name, description, license, maintainer, sysroot)
                 VALUES (?1, ?2, ?3, 'MIT', '', 0)",
                &vals![registry_id, name, description],
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn package_search_ranks_names_and_stays_inside_the_given_registries() {
        let db = Database::open_in_memory().await.unwrap();
        for slug in ["open", "closed"] {
            db.register_registry(slug, &[], false).await.unwrap();
        }
        let open = db.registry_by_slug("open").await.unwrap().unwrap().id;
        let closed = db.registry_by_slug("closed").await.unwrap().unwrap().id;
        add_package(&db, open, "libcurl", "Client library").await;
        add_package(&db, open, "wget", "Like curl").await;
        add_package(&db, open, "curl-tools", "Extras").await;
        add_package(&db, open, "curl", "URL transfers").await;
        add_package(&db, closed, "curl", "Hidden").await;

        let names =
            |hits: Vec<PackageSearchHit>| hits.into_iter().map(|hit| hit.name).collect::<Vec<_>>();

        let hits = db.search_packages(&[open], "CURL", 10).await.unwrap();
        assert!(hits.iter().all(|hit| hit.registry_id == open));
        assert_eq!(names(hits), ["curl", "curl-tools", "libcurl", "wget"]);

        let limited = db.search_packages(&[open], "curl", 2).await.unwrap();
        assert_eq!(names(limited), ["curl", "curl-tools"]);

        // Wildcards are ordinary characters, and no registries means no reads.
        assert!(
            db.search_packages(&[open], "%", 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            db.search_packages(&[open], "c_rl", 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            db.search_packages(&[], "curl", 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn listing_statuses_cover_every_registry_in_one_read() {
        let db = Database::open_in_memory().await.unwrap();
        for slug in ["one", "two"] {
            db.register_registry(slug, &[], false).await.unwrap();
        }

        let statuses = db.registry_listing_statuses().await.unwrap();

        assert_eq!(statuses.len(), 2);
        assert!(statuses.values().all(|status| status.state == "empty"));
    }
}
