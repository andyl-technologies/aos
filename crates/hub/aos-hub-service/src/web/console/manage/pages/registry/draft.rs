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
pub(crate) const DRAFT_CONSEQUENCE: &str = "This saves a draft. Visitors see no difference until someone with a trusted signing key merges it from the command line.";

/// Reports a saved draft and how to put it live.
pub(crate) fn receipt(cx: &Cx, change_id: &str, back: String) -> Receipt {
    let command = merge_command("", &ChangeId(change_id.to_string()));
    let receipt = Receipt::done("Draft saved", back).page(html! {
        (ui::note(Tone::Busy, "One more step: sign and merge it", html! {
            p { "This registry's configuration is signed, so the Hub can't put the change live by itself. Someone with a trusted signing key runs this command." }
        }))
        (ui::copyable(&command))
        p.dim {
            "Replace " code { "<configured-registry>" } " with the name you gave this registry in your local "
            code { "apr" } " configuration."
        }
    });
    if cx.allows("audit.read") {
        receipt.link("See change requests", cx.page_href("changes"))
    } else {
        receipt
    }
}
