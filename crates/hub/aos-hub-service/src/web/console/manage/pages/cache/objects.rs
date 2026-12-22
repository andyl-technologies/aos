//! Browsing what a cache stores, and why each object is there.
//!
//! One page serves both views. `?q=` searches by name, hash, or store path, and
//! `?object=<hash>` opens the details of one object.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::shared::{
    FULL_PAGE, bytes, count, find_object, integrations, object_link, reason, search_text,
};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Longest dependency list drawn; the totals above it are always complete.
const CLOSURE_ROWS: usize = 200;

/// Renders the object list or one object's details.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let selected = cx.query.get("object");
    if !selected.is_empty() {
        return details(cx, selected).await;
    }

    // Uploading is only offered to people who may change the cache.
    let uploader = if cx.allows("registry.configure") {
        Some(super::super::uploads::cache_objects(cx).await?)
    } else {
        None
    };
    let query = cx.query.get("q");
    let found = search(cx, query, cx.query.get("page")).await?;

    let body = html! {
        (ui::section("Stored objects", "Every build this cache can serve. New uploads can take up to 15 minutes to show here.", html! {
            (search_form(query))
            (results(cx, query, &found))
        }))
        @if let Some(uploader) = &uploader { (uploader.panel) }
        (ui::note(Tone::Quiet, "Objects can't be edited or deleted one at a time", html! {
            p { "A stored build never changes, and others may depend on it. To remove what nobody needs, decide "
                a href=(cx.page_href("retention")) { "what to keep" } ", then "
                a href=(cx.page_href("gc")) { "clean up the rest" } "." }
        }))
    };
    let page = Page::new("Objects", body).lead(
        "Browse the builds stored here, see what each one needs, and find out why it's kept.",
    );
    Ok(match uploader {
        Some(uploader) => uploader.allow_on(page),
        None => page,
    })
}

async fn search(cx: &Cx, query: &str, page: &str) -> Result<pb::SearchCacheResponse, PageError> {
    let request = pb::SearchCacheRequest {
        cache_id: cx.cache_slug()?.to_string(),
        query: search_text(query),
        page_size: PAGE_SIZE,
        page_token: page.to_string(),
    };
    Ok(cx.svc.search_cache(cx.auth(), request).await?)
}

fn search_form(query: &str) -> Html {
    html! {
        form.filter method="get" role="search" {
            label.sr-only for="object-search" { "Search objects" }
            input.input #object-search type="search" name="q" value=(query)
                placeholder="Name, hash, or /nix/store path";
            button.button.secondary type="submit" { "Search" }
        }
    }
}

fn results(cx: &Cx, query: &str, found: &pb::SearchCacheResponse) -> Html {
    let rows: Vec<Vec<Html>> = found
        .objects
        .iter()
        .map(|object| {
            vec![
                object_link(cx, &object.store_hash, &object.store_name),
                html! { (bytes(object.file_size)) },
                html! { (object.refs.len()) },
                ui::time(object.uploaded_at),
            ]
        })
        .collect();

    let empty = if query.is_empty() {
        ui::empty(
            "Nothing is stored yet",
            "Push a build from the command line, or add files below. If you just uploaded something, check again in a few minutes.",
            Some(ui::button_secondary("See how to push", &cx.route.base_path)),
        )
    } else {
        ui::empty(
            "No object matches",
            "Check the spelling, or search for part of the name. Objects that were cleaned up no longer appear.",
            Some(ui::button_secondary("Show all objects", &cx.here_with(&[]))),
        )
    };

    let paging = !cx.query.get("page").is_empty();
    let first = paging.then(|| link(cx, query, ""));
    let next = (!found.next_page_token.is_empty()).then(|| link(cx, query, &found.next_page_token));
    html! {
        (ui::table("Stored objects", &["Object", "Download size", "Needs", "Added"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

fn link(cx: &Cx, query: &str, page: &str) -> String {
    let parameters: Vec<_> = [("q", query), ("page", page)]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    cx.here_with(&parameters)
}

async fn details(cx: &Cx, selected: &str) -> Result<Page, PageError> {
    let hash = search_text(selected);
    let Some(object) = find_object(cx, &hash).await? else {
        return Ok(missing(cx, selected));
    };

    let slug = cx.cache_slug()?.to_string();
    let request = pb::CacheClosureRequest {
        cache_id: slug.clone(),
        store_hash: hash.clone(),
    };
    let closure = cx.svc.cache_closure(cx.auth(), request).await?;
    let request = pb::ExplainRetentionRequest {
        cache_id: slug,
        store_hash: hash.clone(),
    };
    let retention = cx.svc.explain_retention(cx.auth(), request).await?;
    let pins = pins(cx, &hash).await?;
    let connected = integrations(cx).await?.len();

    let pin = html! {
        @if cx.allows("cache.retention.manage") {
            (ui::button_secondary("Pin it", &cx.action_href_with("pin-add", &[("object", &hash)])))
        }
    };
    let body = html! {
        (ui::section("Object", "", ui::facts(&[
            ("Store path", ui::copyable(&format!("/nix/store/{}", full_name(&object)))),
            ("Download size", html! { (bytes(object.file_size)) }),
            ("Unpacked size", html! { (bytes(object.nar_size)) }),
            ("Compression", html! { (super::settings::compression_label(&object.compression)) }),
            ("Added", ui::time(object.uploaded_at)),
            ("Signed", html! { @if object.signature.is_empty() { (ui::badge(Tone::Warn, "Not signed")) } @else { (ui::badge(Tone::Good, "Signed")) } }),
        ])))
        (ui::section_with("Why it's kept", "Cleanup never deletes an object while a reason to keep it exists.", pin,
            kept(cx, &retention, &pins, connected)))
        (ui::section("What it needs", "Everything a machine downloads along with this object.", needs(cx, &object, &closure)))
        (technical(&object))
    };
    Ok(Page::new(display_name(&object).to_string(), body)
        .lead("One stored build.")
        .action(ui::button_secondary("All objects", &cx.here_with(&[]))))
}

fn missing(cx: &Cx, selected: &str) -> Page {
    let body = ui::empty(
        "This cache doesn't hold that object",
        &format!(
            "Nothing matches {selected}. It may have been cleaned up, or never uploaded here."
        ),
        Some(ui::button_secondary("Show all objects", &cx.here_with(&[]))),
    );
    Page::new("Object not found", body)
}

/// Lists live hand-made pins on one object, for their reasons.
async fn pins(cx: &Cx, hash: &str) -> Result<Vec<pb::ManualRetentionRoot>, PageError> {
    let slug = cx.cache_slug()?;
    let mut pins = collect(|page_token| async move {
        let request = pb::ListRetentionRootsRequest {
            cache_id: slug.to_string(),
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx.svc.list_retention_roots(cx.auth(), request).await?;
        Ok::<_, RpcError>((page.roots, page.next_page_token))
    })
    .await?;
    pins.retain(|pin| pin.store_hash == hash && pin.deleted_at.is_none());
    Ok(pins)
}

fn kept(
    cx: &Cx,
    retention: &pb::ExplainRetentionResponse,
    pins: &[pb::ManualRetentionRoot],
    connected: usize,
) -> Html {
    if retention.reasons.is_empty() {
        return html! {
            p { "No keep rule or pin names this object directly. It stays only while another kept object needs it; otherwise the next cleanup may remove it." }
            @if connected == 0 {
                p { "No registry is connected, so no release protects anything here. "
                    a href=(cx.action_href("cache-connect")) { "Connect a registry" } "." }
            }
        };
    }

    // Many packages of one release repeat the same sentence.
    let mut sentences: Vec<String> = retention.reasons.iter().map(reason).collect();
    sentences.sort();
    sentences.dedup();
    html! {
        ul { @for sentence in &sentences { li { (sentence) } } }
        @for pin in pins {
            p { "Pin note: " q { (pin.reason) }
                @if let Some(lease) = &pin.current_lease { " · expires " (ui::time(lease.expires_at)) }
                " · " a href=(cx.page_href("retention")) { "Manage pins" } }
        }
    }
}

fn needs(cx: &Cx, object: &pb::CacheObject, closure: &pb::CacheClosureResponse) -> Html {
    let others: Vec<_> = closure
        .nodes
        .iter()
        .filter(|node| node.store_hash != object.store_hash)
        .collect();
    let absent = others.iter().filter(|node| !node.present).count();
    let direct = |hash: &str| {
        object
            .refs
            .iter()
            .any(|reference| reference.starts_with(hash))
    };

    let rows: Vec<Vec<Html>> = others
        .iter()
        .take(CLOSURE_ROWS)
        .map(|node| {
            vec![
                html! { @if node.present { (object_link(cx, &node.store_hash, &node.store_name)) } @else { code { (node.store_hash) } } },
                html! { @if direct(&node.store_hash) { "Directly" } @else { "Through another object" } },
                html! { @if node.present { (bytes(node.file_size)) } @else { (ui::badge(Tone::Warn, "Not in this cache")) } },
            ]
        })
        .collect();

    html! {
        p { (count(others.len() as u64, "other object")) ", " strong { (bytes(closure.total_size)) } " in total with this one." }
        @if absent > 0 {
            (ui::note(Tone::Warn, "Some of these aren't stored here", html! {
                p { (count(absent as u64, "object")) " must come from another cache, or the machine builds them from source." }
            }))
        }
        (ui::filterable("objects", rows.len(), ui::table(
            "Objects it needs", &["Object", "Needed", "Download size"], &rows,
            html! { p.dim { "It doesn't need anything else." } },
        )))
        @if others.len() > CLOSURE_ROWS {
            p.dim { "Showing the first " (CLOSURE_ROWS) " of " (others.len()) ". Open an object to follow its own list." }
        }
    }
}

fn technical(object: &pb::CacheObject) -> Html {
    let text = |value: &str| {
        let value = value.to_string();
        html! { @if value.is_empty() { span.dim { "Not recorded" } } @else { code { (value) } } }
    };
    html! {
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Store hash", ui::hash(&object.store_hash)),
                ("Archive hash", ui::hash(&object.nar_hash)),
                ("File hash", ui::hash(&object.file_hash)),
                ("File address", text(&object.nar_url)),
                ("Built by", text(&object.deriver)),
                ("Content address", text(&object.content_address)),
                ("Signature", text(&object.signature)),
            ]))
        }
    }
}

fn display_name(object: &pb::CacheObject) -> &str {
    if object.store_name.is_empty() {
        &object.store_hash
    } else {
        &object.store_name
    }
}

/// Returns the last component of the object's store path.
fn full_name(object: &pb::CacheObject) -> String {
    if object.store_name.is_empty() || object.store_name.starts_with(&object.store_hash) {
        display_name(object).to_string()
    } else {
        format!("{}-{}", object.store_hash, object.store_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_paths_never_repeat_the_hash() {
        let object = |name: &str| pb::CacheObject {
            store_hash: "abc".into(),
            store_name: name.into(),
            ..Default::default()
        };
        assert_eq!(full_name(&object("hello-1")), "abc-hello-1");
        assert_eq!(full_name(&object("abc-hello-1")), "abc-hello-1");
        assert_eq!(full_name(&object("")), "abc");
    }
}
