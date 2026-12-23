//! Server-rendered management pages and guided changes.
//!
//! A request resolves its session, scope, and live permissions once into a
//! [`Cx`](cx::Cx). Pages read through the canonical service with it, and every
//! change follows the lifecycle in [`action`]. Nothing here talks to the
//! database directly to decide access, so pages, the Connect API, and the CLI
//! cannot disagree about who may do what.
//!
//! - [`cx`] - request context and pagination.
//! - [`action`] - plan, review, apply, and outcome.
//! - [`form`] and [`values`] - declarative fields and drafts.
//! - [`problem`] - failures in plain language.
//! - [`ui`] and [`viz`] - shared components and diagrams.
//! - [`pages`] - the pages themselves, grouped by scope.

pub(crate) mod action;
pub(crate) mod actors;
pub(crate) mod cx;
pub(crate) mod form;
pub(crate) mod pages;
pub(crate) mod permissions;
pub(crate) mod problem;
mod serve;
pub(crate) mod ui;
pub(crate) mod values;
pub(crate) mod viz;

pub(crate) use serve::serve;
