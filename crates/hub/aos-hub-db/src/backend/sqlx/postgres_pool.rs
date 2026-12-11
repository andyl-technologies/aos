//! Checks idle PostgreSQL connections without a ping before every hot query.
//!
//! Query and transaction errors still propagate to the caller. This policy
//! never retries a statement or an uncertain commit; it only replaces idle
//! connections that fail the pool's acquisition health check. Pool sizing and
//! timeouts can be tuned via environment variables for managed PostgreSQL
//! instances with bounded connection budgets.

use std::time::Duration;

use sqlx::{Connection as _, Executor as _, postgres::PgPoolOptions};

const HEALTH_CHECK_IDLE: Duration = Duration::from_secs(1);

/// Default maximum pooled PostgreSQL connections per `aos-hub` process.
///
/// Sized conservatively so multi-replica deployments fit comfortably within
/// standard managed PostgreSQL connection ceilings while leaving headroom for
/// concurrent reads alongside row-locked writes.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 16;

/// Default connection checkout timeout in seconds.
pub const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 10;

/// Default idle connection lifetime in seconds before reaping.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

/// Default maximum connection age in seconds before graceful recycling.
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 1_800;

/// Pool sizing and timeout configuration parsed from `HUB_DB_*` environment
/// variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostgresPoolConfig {
    /// Maximum connections held open by this process (`HUB_DB_MAX_CONNECTIONS`).
    pub max_connections: u32,
    /// Maximum wait to check out a connection (`HUB_DB_ACQUIRE_TIMEOUT_SECS`).
    pub acquire_timeout: Duration,
    /// Maximum idle time before closing a connection (`HUB_DB_IDLE_TIMEOUT_SECS`).
    pub idle_timeout: Duration,
    /// Maximum lifetime before recycling a connection (`HUB_DB_MAX_LIFETIME_SECS`).
    pub max_lifetime: Duration,
    /// Optional PostgreSQL `statement_timeout` applied to each new session
    /// (`HUB_DB_STATEMENT_TIMEOUT_SECS`).
    pub statement_timeout: Option<Duration>,
}

impl Default for PostgresPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            acquire_timeout: Duration::from_secs(DEFAULT_ACQUIRE_TIMEOUT_SECS),
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            max_lifetime: Duration::from_secs(DEFAULT_MAX_LIFETIME_SECS),
            statement_timeout: None,
        }
    }
}

impl PostgresPoolConfig {
    /// Loads pool configuration from `HUB_DB_*` environment variables, falling
    /// back to safe defaults for unset values and logging warnings on invalid
    /// values.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Loads pool configuration from an arbitrary key-value lookup (used by
    /// unit tests without mutating process environment variables).
    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut config = Self::default();
        if let Some(value) = parse_positive_u32(&lookup, "HUB_DB_MAX_CONNECTIONS") {
            config.max_connections = value.clamp(1, 256);
        }
        if let Some(value) = parse_positive_u64(&lookup, "HUB_DB_ACQUIRE_TIMEOUT_SECS") {
            config.acquire_timeout = Duration::from_secs(value.clamp(1, 300));
        }
        if let Some(value) = parse_positive_u64(&lookup, "HUB_DB_IDLE_TIMEOUT_SECS") {
            config.idle_timeout = Duration::from_secs(value.clamp(5, 86_400));
        }
        if let Some(value) = parse_positive_u64(&lookup, "HUB_DB_MAX_LIFETIME_SECS") {
            config.max_lifetime = Duration::from_secs(value.clamp(30, 86_400));
        }
        if let Some(value) = parse_positive_u64(&lookup, "HUB_DB_STATEMENT_TIMEOUT_SECS") {
            config.statement_timeout = Some(Duration::from_secs(value.clamp(1, 3_600)));
        }
        config
    }

    /// Converts this configuration into a [`PgPoolOptions`] builder with idle
    /// liveness checks and optional session-level `statement_timeout`.
    #[must_use]
    pub fn into_pool_options(self) -> PgPoolOptions {
        let statement_timeout_ms = self
            .statement_timeout
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64);
        let mut pool = PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
            .idle_timeout(Some(self.idle_timeout))
            .max_lifetime(Some(self.max_lifetime))
            .test_before_acquire(false)
            .before_acquire(|connection, metadata| {
                Box::pin(async move {
                    // A ping on each checkout doubles the wire exchanges for short
                    // reads. Recently used connections already completed a protocol
                    // exchange; idle connections still prove liveness before reuse.
                    if metadata.idle_for >= HEALTH_CHECK_IDLE {
                        connection.ping().await?;
                    }
                    Ok(true)
                })
            });
        if let Some(timeout_ms) = statement_timeout_ms {
            let sql = format!("SET statement_timeout = '{timeout_ms}ms'");
            pool = pool.after_connect(move |connection, _meta| {
                let sql = sql.clone();
                Box::pin(async move {
                    connection.execute(sql.as_str()).await?;
                    Ok(())
                })
            });
        }
        pool
    }
}

fn parse_positive_u32<F>(lookup: &F, name: &str) -> Option<u32>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = lookup(name)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u32>() {
        Ok(value) if value > 0 => Some(value),
        _ => {
            tracing::warn!(env = name, value = %trimmed, "ignoring invalid PostgreSQL pool setting");
            None
        }
    }
}

fn parse_positive_u64<F>(lookup: &F, name: &str) -> Option<u64>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = lookup(name)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u64>() {
        Ok(value) if value > 0 => Some(value),
        _ => {
            tracing::warn!(env = name, value = %trimmed, "ignoring invalid PostgreSQL pool setting");
            None
        }
    }
}

pub(super) fn options() -> PgPoolOptions {
    PostgresPoolConfig::from_env().into_pool_options()
}

#[cfg(test)]
mod tests {
    use anyhow::{ensure, Result};
    use sqlx::postgres::PgConnectOptions;

    use super::*;

    #[test]
    fn pool_config_defaults_and_env_overrides() {
        let defaults = PostgresPoolConfig::from_lookup(|_| None);
        assert_eq!(defaults.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(
            defaults.acquire_timeout,
            Duration::from_secs(DEFAULT_ACQUIRE_TIMEOUT_SECS)
        );
        assert_eq!(
            defaults.idle_timeout,
            Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS)
        );
        assert_eq!(
            defaults.max_lifetime,
            Duration::from_secs(DEFAULT_MAX_LIFETIME_SECS)
        );
        assert_eq!(defaults.statement_timeout, None);

        let custom = PostgresPoolConfig::from_lookup(|key| match key {
            "HUB_DB_MAX_CONNECTIONS" => Some("24".into()),
            "HUB_DB_ACQUIRE_TIMEOUT_SECS" => Some("15".into()),
            "HUB_DB_IDLE_TIMEOUT_SECS" => Some("120".into()),
            "HUB_DB_MAX_LIFETIME_SECS" => Some("900".into()),
            "HUB_DB_STATEMENT_TIMEOUT_SECS" => Some("30".into()),
            _ => None,
        });
        assert_eq!(custom.max_connections, 24);
        assert_eq!(custom.acquire_timeout, Duration::from_secs(15));
        assert_eq!(custom.idle_timeout, Duration::from_secs(120));
        assert_eq!(custom.max_lifetime, Duration::from_secs(900));
        assert_eq!(custom.statement_timeout, Some(Duration::from_secs(30)));

        // Invalid or zero values fall back safely to defaults.
        let invalid = PostgresPoolConfig::from_lookup(|key| match key {
            "HUB_DB_MAX_CONNECTIONS" => Some("0".into()),
            "HUB_DB_ACQUIRE_TIMEOUT_SECS" => Some("not-a-number".into()),
            "HUB_DB_STATEMENT_TIMEOUT_SECS" => Some("".into()),
            _ => None,
        });
        assert_eq!(invalid.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(
            invalid.acquire_timeout,
            Duration::from_secs(DEFAULT_ACQUIRE_TIMEOUT_SECS)
        );
        assert_eq!(invalid.statement_timeout, None);
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
    async fn idle_broken_connection_is_replaced_before_query_dispatch() -> Result<()> {
        let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")?;
        ensure!(socket.starts_with('/'), "a local Unix socket is required");
        let connect = PgConnectOptions::new()
            .host(&socket)
            .username("postgres")
            .database("postgres");
        let pool = options()
            .max_connections(1)
            .connect_with(connect.clone())
            .await?;
        let mut admin = sqlx::PgConnection::connect_with(&connect).await?;

        let original: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&pool)
            .await?;
        let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(original)
            .fetch_one(&mut admin)
            .await?;
        ensure!(killed, "the isolated fixture connection must terminate");
        tokio::time::sleep(HEALTH_CHECK_IDLE + Duration::from_millis(100)).await;

        let replacement: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&pool)
            .await?;
        ensure!(replacement != original, "the dead connection was reused");

        pool.close().await;
        admin.close().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
    async fn recent_connection_failure_cannot_acknowledge_or_replay_a_write() -> Result<()> {
        let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")?;
        ensure!(socket.starts_with('/'), "a local Unix socket is required");
        let connect = PgConnectOptions::new()
            .host(&socket)
            .username("postgres")
            .database("postgres");
        let pool = options()
            .max_connections(1)
            .connect_with(connect.clone())
            .await?;
        let mut admin = sqlx::PgConnection::connect_with(&connect).await?;
        let mut transaction = pool.begin().await?;
        let original: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *transaction)
            .await?;
        sqlx::query("CREATE TEMP TABLE unacknowledged_write (value BIGINT)")
            .execute(&mut *transaction)
            .await?;
        let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(original)
            .fetch_one(&mut admin)
            .await?;
        ensure!(killed, "the isolated fixture connection must terminate");

        ensure!(
            sqlx::query("INSERT INTO unacknowledged_write VALUES (1)")
                .execute(&mut *transaction)
                .await
                .is_err(),
            "a disconnected write must not succeed"
        );
        ensure!(transaction.commit().await.is_err(), "commit must fail");

        pool.close().await;
        admin.close().await?;
        Ok(())
    }
}
