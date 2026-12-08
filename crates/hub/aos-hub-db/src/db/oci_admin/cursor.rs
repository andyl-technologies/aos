//! Opaque OCI administration keyset cursors.

use anyhow::Result;

use super::{OCI_ADMIN_MAX_PAGE_SIZE, OciAdminPage};
use crate::db::Database;
use crate::db::pagination::{self, PageContext};

const LABEL: &str = "OCI administration";

pub(super) fn validate_page_size(limit: u32) -> Result<i64> {
    pagination::validate_page_size(limit, OCI_ADMIN_MAX_PAGE_SIZE, LABEL)
}

pub(super) async fn page_context(
    database: &Database,
    registry_id: i64,
    selector: &str,
    cursor: Option<&str>,
) -> Result<PageContext> {
    let mutation_epoch = pagination::registry_mutation_epoch(database, registry_id).await?;
    pagination::decode_page_context(registry_id, mutation_epoch, selector, cursor, LABEL)
}

pub(super) fn finish_page<T>(
    items: Vec<T>,
    limit: u32,
    _registry_id: i64,
    _selector: &str,
    context: &PageContext,
    key: impl FnOnce(&T) -> (String, String),
) -> Result<OciAdminPage<T>> {
    let (items, next_cursor) = pagination::finish_page(items, limit, context, LABEL, key)?;
    Ok(OciAdminPage {
        items,
        next_cursor,
        mutation_epoch: context.mutation_epoch,
    })
}
