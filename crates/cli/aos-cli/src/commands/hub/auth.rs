//! Handles hub auth and local profile management commands.

use crate::cli::HubProfileCmd;
use crate::commands::hub::output::print_hub_json;
use anyhow::Result;
use aos_cli_ui::output::Printer;

/// Handles `aos hub profile {list, use, remove}`.
///
/// # Errors
///
/// Returns an error if the profile store cannot be read, locked, or updated, or
/// if the requested origin is invalid or not stored.
pub(super) fn profile(printer: &Printer, command: &HubProfileCmd) -> Result<()> {
    match command {
        HubProfileCmd::List => {
            let profiles = crate::commands::hub_auth::list_profiles()?;
            if print_hub_json(
                printer,
                "profile_list",
                serde_json::json!({ "profiles": profiles }),
            ) {
                return Ok(());
            }
            if profiles.is_empty() {
                printer.info("no stored Hub profiles; run `aos hub login --hub URL`");
                return Ok(());
            }
            printer.plain("ACTIVE  ORIGIN  ACCESS_EXPIRES_AT  REFRESH_EXPIRES_AT");
            for item in &profiles {
                let marker = if item.active { "*" } else { " " };
                printer.plain(&format!(
                    "{marker}       {}  {}  {}",
                    item.origin, item.access_expires_at, item.refresh_expires_at
                ));
            }
            Ok(())
        }
        HubProfileCmd::Use { origin } => {
            let active = crate::commands::hub_auth::use_profile(origin)?;
            if !print_hub_json(
                printer,
                "profile_use",
                serde_json::json!({ "active_origin": active }),
            ) {
                printer.success(&format!("active Hub profile set to {active}"));
            }
            Ok(())
        }
        HubProfileCmd::Remove { origin } => {
            let removed = crate::commands::hub_auth::remove_profile(origin)?;
            if !print_hub_json(
                printer,
                "profile_remove",
                serde_json::json!({ "removed_origin": removed }),
            ) {
                printer.success(&format!("removed local Hub profile {removed}"));
            }
            Ok(())
        }
    }
}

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
            "access token issued ({}, expires in {}s):",
            grant.token_type, grant.expires_in
        ));
        println!("{}", grant.access_token);
        return Ok(());
    }

    let authorization = aos_hub_client::start_device_authorization(hub, scope, &[]).await?;
    printer.info("Approve this AOS CLI in your browser:");
    printer.plain(&format!("  {}", authorization.verification_uri_complete));
    printer.plain(&format!("  code: {}", authorization.user_code));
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
    let access_expires_at = crate::commands::hub_auth::install_device_grant(hub, grant)?;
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
