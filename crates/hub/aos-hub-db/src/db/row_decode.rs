//! Sequential row-decoding helpers and cursor-pagination utilities for [`Database`].
//!
//! Positional `row.get(0)?`, `row.get(1)?`, ... chains repeat across every
//! `db/` submodule and invite off-by-one column drift. [`RowReader`] and the
//! [`from_row!`] / [`row_decoder!`] macros decode columns strictly in
//! `SELECT` order without manual indices, while [`Database::query_cursor_page`]
//! centralizes the over-fetch (`limit + 1`) cursor trimming pattern.

use anyhow::Result;
use serde::de::DeserializeOwned;

use crate::value::{FromValue, Row, Value};

use super::{Database, DeliveryIdentityPage};

/// Stateful sequential column reader over a single [`Row`].
pub(crate) struct RowReader<'a> {
    row: &'a Row,
    index: usize,
}

impl<'a> RowReader<'a> {
    /// Starts reading columns of `row` from index `0`.
    pub(crate) fn new(row: &'a Row) -> Self {
        Self { row, index: 0 }
    }

    /// Decodes the next column in `SELECT` order.
    ///
    /// # Errors
    ///
    /// Returns an error if the column is missing or has an incompatible type.
    pub(crate) fn next<T: FromValue>(&mut self) -> Result<T> {
        let index = self.index;
        self.index += 1;
        self.row.get(index)
    }

    /// Decodes the next text column as JSON, falling back to `T::default()`
    /// when deserialization fails (preserving historical lenient row decoding).
    ///
    /// # Errors
    ///
    /// Returns an error if the column is missing or is not text.
    pub(crate) fn json_or_default<T: DeserializeOwned + Default>(&mut self) -> Result<T> {
        let raw: String = self.next()?;
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }
}

/// Decodes struct fields sequentially from an existing [`RowReader`].
///
/// Supported field forms:
/// - `field` — reads the next column via `reader.next()?`
/// - `field: json_default` — reads a JSON text column via `reader.json_or_default()?`
/// - `field: { NestedType { ... } }` — decodes a nested struct sequentially
/// - `field = expr` — evaluates `expr` without automatically advancing `reader`
macro_rules! from_row_fields {
    ($reader:ident => $($ty:ident)::+ { $($rest:tt)* }) => {
        from_row_fields!(@munch $reader, [$($ty)::+], [], $($rest)*)
    };
    (@munch $reader:ident, [$($ty:tt)+], [$($done:tt)*] $(,)?) => {
        $($ty)+ { $($done)* }
    };
    (@munch $reader:ident, [$($ty:tt)+], [$($done:tt)*], $field:ident : { $($nested:ident)::+ { $($inner:tt)* } } $(, $($rest:tt)*)?) => {
        from_row_fields!(
            @munch $reader,
            [$($ty)+],
            [$($done)* $field: from_row_fields!($reader => $($nested)::+ { $($inner)* }),],
            $($($rest)*)?
        )
    };
    (@munch $reader:ident, [$($ty:tt)+], [$($done:tt)*], $field:ident : json_default $(, $($rest:tt)*)?) => {
        from_row_fields!(
            @munch $reader,
            [$($ty)+],
            [$($done)* $field: $reader.json_or_default()?,],
            $($($rest)*)?
        )
    };
    (@munch $reader:ident, [$($ty:tt)+], [$($done:tt)*], $field:ident = $expr:expr $(, $($rest:tt)*)?) => {
        from_row_fields!(
            @munch $reader,
            [$($ty)+],
            [$($done)* $field: $expr,],
            $($($rest)*)?
        )
    };
    (@munch $reader:ident, [$($ty:tt)+], [$($done:tt)*], $field:ident $(, $($rest:tt)*)?) => {
        from_row_fields!(
            @munch $reader,
            [$($ty)+],
            [$($done)* $field: $reader.next()?,],
            $($($rest)*)?
        )
    };
}

/// Decodes a [`Row`] into `Result<$ty>` using sequential column extraction.
///
/// Pass an optional `with $reader` identifier when computed `= expr` fields
/// need direct access to the [`RowReader`].
macro_rules! from_row {
    ($row:expr => $($ty:ident)::+ { $($fields:tt)* }) => {{
        let mut _row_reader = crate::db::row_decode::RowReader::new($row);
        anyhow::Ok(from_row_fields!(_row_reader => $($ty)::+ { $($fields)* }))
    }};
    ($row:expr, $reader:ident => $($ty:ident)::+ { $($fields:tt)* }) => {{
        let mut $reader = crate::db::row_decode::RowReader::new($row);
        anyhow::Ok(from_row_fields!($reader => $($ty)::+ { $($fields)* }))
    }};
}

/// Defines a `fn $name(row: &Row) -> Result<$ty>` decoder backed by [`from_row!`].
macro_rules! row_decoder {
    ($(#[$meta:meta])* $vis:vis fn $name:ident -> $($ty:ident)::+ { $($fields:tt)* }) => {
        $(#[$meta])*
        $vis fn $name(row: &crate::value::Row) -> anyhow::Result<$($ty)::+> {
            from_row!(row => $($ty)::+ { $($fields)* })
        }
    };
    ($(#[$meta:meta])* $vis:vis fn $name:ident ($reader:ident) -> $($ty:ident)::+ { $($fields:tt)* }) => {
        $(#[$meta])*
        $vis fn $name(row: &crate::value::Row) -> anyhow::Result<$($ty)::+> {
            from_row!(row, $reader => $($ty)::+ { $($fields)* })
        }
    };
}

/// Trims an over-fetched (`limit + 1`) page of records to at most `limit` items
/// and derives the continuation cursor from the last retained record.
pub(crate) fn trim_cursor_page<T>(
    mut records: Vec<T>,
    limit: usize,
    cursor: impl FnOnce(&T) -> String,
) -> (Vec<T>, Option<String>) {
    let next_cursor = if records.len() > limit {
        records.pop();
        records.last().map(cursor)
    } else {
        None
    };
    (records, next_cursor)
}

impl Database {
    /// Executes an over-fetched (`limit + 1`) keyset query, decodes every row,
    /// trims any sentinel row, and returns a [`DeliveryIdentityPage`].
    ///
    /// # Errors
    ///
    /// Returns an error on query or row-decoding failure.
    pub(crate) async fn query_cursor_page<T>(
        &self,
        sql: &str,
        params: &[Value],
        limit: i64,
        decode: impl Fn(&Row) -> Result<T>,
        cursor: impl FnOnce(&T) -> String,
    ) -> Result<DeliveryIdentityPage<T>> {
        let rows = self.backend.query(sql, params).await?;
        let records = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        let (records, next_cursor) = trim_cursor_page(records, limit as usize, cursor);
        Ok(DeliveryIdentityPage {
            records,
            next_cursor,
        })
    }
}
