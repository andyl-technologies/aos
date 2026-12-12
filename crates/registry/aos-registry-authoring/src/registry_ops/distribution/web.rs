//! Static on-CDN web surface generation and upload.

use crate::WebCommand;
use crate::registry::webgen::{self, WebConfig};
use crate::registry_ops::config::{
    registry_upload_auth_config, resolve_registry_name, resolve_upload_urls,
};
use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;

/// `apr web` subcommands for the static on-CDN web surface.
///
/// `generate` renders the committed registry tree into the no-JS web
/// surface — `index.html`, `web/config.json`, `web/index.json`, per-package
/// `web/packages/<name>.json` snapshots, and `browse/<name>.html` static
/// pages — into `--output` (defaulting to a `web` directory beside the
/// registry clone), then optionally uploads it to each `--upload-url`
/// (falling back to the `upload_urls` persisted by `apr origin config` when
/// no flag is given), reusing the same static-upload path as
/// `apr cache generate` / `apr origin upload`.
///
/// The SPA dist (the WASM app) is out of scope here: this command emits the
/// content-bearing no-JS floor that the SPA progressively enhances when it
/// is dropped in alongside.
///
/// # Errors
///
/// Fails when web-surface generation or an upload fails.
pub async fn run_web(config: &ApmConfig, command: &WebCommand, printer: &Printer) -> Result<()> {
    match command {
        WebCommand::Generate {
            output,
            name,
            hub_url,
            accent,
            spa_dist,
            upload_urls,
            auth,
            registry,
        } => {
            let registry_name = resolve_registry_name(config, registry.as_deref())?;
            let dir = config.scope.registries_path().join(&registry_name);
            let output_dir = output.clone().unwrap_or_else(|| dir.join("web"));
            let upload_urls = resolve_upload_urls(config, &registry_name, upload_urls);

            let web_config = WebConfig {
                name: name.clone().unwrap_or_default(),
                accent: accent.clone(),
                hub_url: hub_url.clone(),
                spa_dist: spa_dist.clone(),
            };
            if aos_registry_client::dry_run::active() {
                printer.info(&format!(
                    "Would generate the web surface for registry '{registry_name}'"
                ));
                printer.kv("Output", &output_dir.display().to_string());
                if !upload_urls.is_empty() {
                    printer.kv("Would upload to", &upload_urls.join(", "));
                }
                printer.info("Dry run: nothing was generated or uploaded.");
                return Ok(());
            }

            let written = webgen::generate_web_surface(&dir, &output_dir, web_config)?;

            printer.success(&format!(
                "Generated web surface: {} file(s) in {}",
                written.len(),
                output_dir.display(),
            ));

            if !upload_urls.is_empty() {
                let auth = auth
                    .auth_options_with_config(registry_upload_auth_config(config, &registry_name));
                webgen::upload_web_surface_to_all(&output_dir, &upload_urls, &auth, printer)
                    .await?;
            }

            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "web_generate",
                    "registry": registry_name,
                    "output_dir": output_dir.to_string_lossy().to_string(),
                    "files": written.len(),
                    "upload_urls": upload_urls,
                    "uploaded": !upload_urls.is_empty(),
                }));
            }

            Ok(())
        }
    }
}
