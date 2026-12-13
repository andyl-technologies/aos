//! Grouped integration test suite: `console_suite`.

mod common;
mod support;

#[path = "console_suite/console.rs"]
mod console;
#[path = "console_suite/console_e2e.rs"]
mod console_e2e;
#[path = "console_suite/web.rs"]
mod web;
