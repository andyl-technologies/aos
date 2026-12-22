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
        "All due tasks",
        "Run the scheduled maintenance cycle immediately.",
        false,
    ),
    job(
        "run_topology_probes",
        "Probe storage and delivery",
        "Check storage bindings, endpoints, and routes and refresh status.",
        false,
    ),
    job(
        "rebuild_directory",
        "Rebuild registry directory",
        "Refresh the public registry index on the home page.",
        false,
    ),
    job(
        "recover_cache_writes",
        "Recover cache uploads",
        "Complete or abort interrupted binary cache uploads.",
        false,
    ),
    job(
        "run_cache_gc",
        "Clean up caches",
        "Delete unretained binary cache objects past grace period.",
        false,
    ),
    job(
        "recover_oci_uploads",
        "Recover container uploads",
        "Complete or abort interrupted OCI image uploads.",
        false,
    ),
    job(
        "inventory_oci_providers",
        "Inventory container storage",
        "Scan OCI storage backends before container cleanup.",
        true,
    ),
    job(
        "probe_oci_conditional_deletes",
        "Probe container conditional deletes",
        "Verify storage rejects deletes when an object changed.",
        true,
    ),
    job(
        "run_oci_gc",
        "Clean up containers",
        "Delete unreferenced OCI blobs and manifests.",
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
        let mut field = Field::cards("job", "Task", choices)
            .value("dispatch_maintenance")
            .required();
        if !cleanup {
            field = field.hint("Container cleanup is disabled on this deployment.");
        }
        Ok(Form::new("Run maintenance", cx.route.base_path.clone()).field(field))
    }

    async fn plan(&self, _cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let job = JOBS
            .iter()
            .find(|job| job.key == values.get("job"))
            .ok_or_else(|| ActionError::field("job", "Select a maintenance task."))?;
        let review = Review::direct("run a maintenance task.")
            .change(Change::add("Task", job.label))
            .consequence(job.about)
            .consequence("Runs asynchronously in Operations.")
            .confirm("Run maintenance");
        Ok(if matches!(job.key, "run_cache_gc" | "run_oci_gc") {
            review.consequence("Deleted objects cannot be recovered.")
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
            "Maintenance started",
            cx.page_href("operations"),
        ))
    }
}
