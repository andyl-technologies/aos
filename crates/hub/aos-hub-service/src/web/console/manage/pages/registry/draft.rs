//! Outcome shared by changes to a registry's signed configuration.
//!
//! The Hub never edits signed files by itself. It records a draft, and someone
//! holding a signing key merges that draft from the command line.

use maud::html;

use crate::config::ChangeId;
use crate::git::merge_command;
use crate::web::console::manage::action::Receipt;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::ui::{self, Tone};

/// Explains, before confirming, that the change waits for a signature.
pub(crate) const DRAFT_CONSEQUENCE: &str = "Saves a draft; sign and merge via CLI to apply.";

/// Reports a saved draft and how to put it live.
pub(crate) fn receipt(cx: &Cx, change_id: &str, back: String) -> Receipt {
    let command = merge_command("", &ChangeId(change_id.to_string()));
    let receipt = Receipt::done("Draft saved", back).page(html! {
        (ui::note(Tone::Busy, "Sign and merge draft", html! {
            p { "Run with a trusted signing key to apply." }
        }))
        (ui::copyable(&command))
        p.dim {
            "Replace " code { "<configured-registry>" } " with your local "
            code { "apr" } " registry alias."
        }
    });
    if cx.allows("audit.read") {
        receipt.link("Change requests", cx.page_href("changes"))
    } else {
        receipt
    }
}
