//! Running a scheduled maintenance job now instead of waiting for it.

use aos_hub_api as pb;

use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// One job the Hub can run on demand.
struct Job {
    key: &'static str,
    label: &'static str,
    about: &'static str,
    /// Whether it needs container cleanup, which a deployment can turn off.
    needs_container_cleanup: bool,
}

const fn job(
    key: &'static str,
    label: &'static str,
    about: &'static str,
    needs_container_cleanup: bool,
) -> Job {
    Job {
        key,
        label,
        about,
        needs_container_cleanup,
    }
}

const JOBS: &[Job] = &[
    job(
        "dispatch_maintenance",
        "Everything that's due",
        "Starts the regular maintenance round early. Choose this if you aren't sure.",
        false,
    ),
    job(
        "run_topology_probes",
        "Check storage and delivery",
        "Tests storage, endpoints, and routes, and updates their status.",
        false,
    ),
    job(
        "rebuild_directory",
        "Rebuild the public registry list",
        "Use it when a registry is missing from the front page or shows old details.",
        false,
    ),
    job(
        "recover_cache_writes",
        "Recover interrupted cache uploads",
        "Finishes or clears uploads that stopped partway.",
        false,
    ),
    job(
        "run_cache_gc",
        "Clean up caches",
        "Deletes cache objects that each cache's own rules no longer keep.",
        false,
    ),
    job(
        "recover_oci_uploads",
        "Recover interrupted container uploads",
        "Finishes or clears image uploads that stopped partway.",
        false,
    ),
    job(
        "inventory_oci_providers",
        "Take stock of container storage",
        "Lists what is stored, so cleanup knows what exists.",
        true,
    ),
    job(
        "probe_oci_conditional_deletes",
        "Check that container storage can delete safely",
        "Tests that storage refuses to delete an object that changed in the meantime.",
        true,
    ),
    job(
        "run_oci_gc",
        "Clean up containers",
        "Deletes container data that no image uses anymore.",
        true,
    ),
];

/// Schedules one maintenance job immediately.
pub(super) struct RunMaintenance;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RunMaintenance {
    fn meta(&self) -> Meta {
        Meta {
            key: "maintenance-run",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let cleanup = cx.svc.container_rollout.garbage_collection;
        let choices = JOBS
            .iter()
            .filter(|job| cleanup || !job.needs_container_cleanup)
            .map(|job| Choice::new(job.key, job.label).about(job.about))
            .collect();
        let mut field = Field::cards("job", "What should run?", choices)
            .value("dispatch_maintenance")
            .required();
        if !cleanup {
            field = field.hint(
                "Container cleanup is turned off for this deployment, so its jobs aren't listed.",
            );
        }
        Ok(Form::new("Run maintenance now", cx.route.base_path.clone())
            .intro("The Hub does all of this on a schedule. Run something early when you don't want to wait.")
            .submit("Continue")
            .field(field))
    }

    async fn plan(&self, _cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let job = JOBS
            .iter()
            .find(|job| job.key == values.get("job"))
            .ok_or_else(|| ActionError::field("job", "Choose what should run."))?;
        let review = Review::direct("start a maintenance job now.")
            .change(Change::add("Run", job.label))
            .consequence(job.about)
            .consequence("It runs in the background. You can keep working.")
            .confirm("Run now");
        Ok(if matches!(job.key, "run_cache_gc" | "run_oci_gc") {
            review.consequence("Deleted objects can't be brought back. Nothing is deleted that the scheduled run would have kept.")
        } else {
            review
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .trigger_instance_maintenance(
                cx.auth(),
                pb::TriggerInstanceMaintenanceRequest {
                    job: values.get("job").to_string(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "Maintenance started. Any work it creates appears here.",
            cx.page_href("operations"),
        ))
    }
}
