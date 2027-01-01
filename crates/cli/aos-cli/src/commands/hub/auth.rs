//! Handles hub authentication and local profile management commands.

use crate::cli::HubProfileCmd;
use crate::commands::hub::output::print_hub_json;
use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer, format_table};

/// Handles `aos hub login` through device authorization or explicit bootstrap.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn login(
    printer: &Printer,
    hub: &str,
    provisioning_token: Option<&str>,
    scope: Option<&str>,
) -> Result<()> {
    if let Some(provisioning_token) = provisioning_token {
        let grant = aos_hub_client::exchange_token(hub, provisioning_token).await?;
        if print_hub_json(
            printer,
            "login",
            serde_json::json!({
                "access_token": grant.access_token,
                "token_type": grant.token_type,
                "expires_in": grant.expires_in,
                "stored": false,
            }),
        ) {
            return Ok(());
        }
        printer.info(&format!(
            "access token issued ({}, expires in {}s; not saved to local profiles):",
            grant.token_type, grant.expires_in
        ));
        println!("{}", grant.access_token);
        return Ok(());
    }

    let authorization = aos_hub_client::start_device_authorization(hub, scope, &[]).await?;
    {
        let mut stderr = std::io::stderr().lock();
        emit_device_authorization_prompt(
            printer,
            &authorization.verification_uri_complete,
            &authorization.user_code,
            &mut stderr,
        )?;
    }
    let started = std::time::Instant::now();
    let mut interval = authorization.interval.max(1) as u64;
    let grant = loop {
        if started.elapsed().as_secs() >= authorization.expires_in.max(1) as u64 {
            anyhow::bail!("device authorization expired");
        }
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        match aos_hub_client::poll_device_token(hub, &authorization.device_code).await? {
            aos_hub_client::DeviceTokenPoll::Pending => {}
            aos_hub_client::DeviceTokenPoll::SlowDown => interval = interval.saturating_add(5),
            aos_hub_client::DeviceTokenPoll::Granted(grant) => break grant,
        }
    };
    let access_expires_at = crate::commands::auth::install_device_grant(hub, grant)?;
    if print_hub_json(
        printer,
        "login",
        serde_json::json!({
            "hub": hub,
            "stored": true,
            "access_expires_at": access_expires_at,
        }),
    ) {
        return Ok(());
    }
    printer.success(&format!("signed in to {hub}"));
    Ok(())
}

/// Handles `aos hub profile {list, show, use, remove}`.
///
/// # Errors
///
/// Returns an error if the profile store cannot be read or written, or if the
/// requested Hub origin is invalid or not stored locally.
pub(super) fn profile(printer: &Printer, command: &HubProfileCmd) -> Result<()> {
    match command {
        HubProfileCmd::List => {
            let inventory = crate::commands::auth::list_profiles()?;
            if print_hub_json(printer, "profile_list", serde_json::to_value(&inventory)?) {
                return Ok(());
            }
            if inventory.profiles.is_empty() {
                printer.info("no stored Hub profiles");
                return Ok(());
            }
            let rows = inventory
                .profiles
                .iter()
                .map(|profile| {
                    vec![
                        profile.origin.clone(),
                        if profile.active { "yes" } else { "no" }.to_string(),
                        profile.access_expires_at.to_string(),
                        profile.refresh_expires_at.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            for line in format_table(
                &[
                    "ORIGIN",
                    "ACTIVE",
                    "ACCESS_EXPIRES_AT",
                    "REFRESH_EXPIRES_AT",
                ],
                &rows,
            ) {
                printer.plain(&line);
            }
            Ok(())
        }
        HubProfileCmd::Show { origin } => {
            let summary = crate::commands::auth::show_profile(origin.as_deref())?;
            if print_hub_json(
                printer,
                "profile_show",
                serde_json::json!({ "profile": summary }),
            ) {
                return Ok(());
            }
            printer.header(&summary.origin);
            printer.kv("active", if summary.active { "yes" } else { "no" });
            printer.kv("access expires at", &summary.access_expires_at.to_string());
            printer.kv(
                "refresh expires at",
                &summary.refresh_expires_at.to_string(),
            );
            Ok(())
        }
        HubProfileCmd::Use { origin } => {
            let summary = crate::commands::auth::use_profile(origin)?;
            if print_hub_json(
                printer,
                "profile_use",
                serde_json::json!({ "profile": summary }),
            ) {
                return Ok(());
            }
            printer.success(&format!("active Hub profile set to {}", summary.origin));
            Ok(())
        }
        HubProfileCmd::Remove { origin } => {
            let removed = crate::commands::auth::remove_profile(origin)?;
            if print_hub_json(
                printer,
                "profile_remove",
                serde_json::json!({
                    "origin": removed.origin,
                    "removed": true,
                    "active_origin": removed.active_origin,
                }),
            ) {
                return Ok(());
            }
            printer.success(&format!("removed local Hub profile {}", removed.origin));
            if let Some(active) = removed.active_origin.as_deref() {
                printer.info(&format!("active Hub profile is now {active}"));
            }
            Ok(())
        }
    }
}

/// Emits the browser approval URL and device code before polling begins.
///
/// In `--json` and `--quiet` modes [`Printer::info`] and [`Printer::plain`] are
/// suppressed, so writing directly to `stderr` keeps stdout clean for JSON
/// while ensuring the operator can still see the code required to finish login.
fn emit_device_authorization_prompt(
    printer: &Printer,
    verification_uri_complete: &str,
    user_code: &str,
    stderr: &mut impl std::io::Write,
) -> Result<()> {
    match printer.mode() {
        OutputMode::Json | OutputMode::Quiet => {
            writeln!(stderr, "Approve this AOS CLI in your browser:")?;
            writeln!(stderr, "  {verification_uri_complete}")?;
            writeln!(stderr, "  code: {user_code}")?;
            stderr.flush()?;
        }
        OutputMode::Normal | OutputMode::Verbose => {
            printer.info("Approve this AOS CLI in your browser:");
            printer.plain(&format!("  {verification_uri_complete}"));
            printer.plain(&format!("  code: {user_code}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_prompt_is_visible_on_stderr_in_json_and_quiet_modes() {
        for printer in [Printer::new(0, false, true), Printer::new(0, true, false)] {
            let mut stderr = Vec::new();
            emit_device_authorization_prompt(
                &printer,
                "https://hub.example/activate?user_code=ABCD-EFGH",
                "ABCD-EFGH",
                &mut stderr,
            )
            .expect("writing device prompt succeeds");
            let rendered = String::from_utf8(stderr).expect("UTF-8 stderr");
            assert!(
                rendered.contains("https://hub.example/activate?user_code=ABCD-EFGH"),
                "missing verification URL in {rendered:?}"
            );
            assert!(
                rendered.contains("code: ABCD-EFGH"),
                "missing user code in {rendered:?}"
            );
        }
    }
}
