//! Lean Cloudflare Workers entry points for the `hybrid` topology build.
//!
//! This entry module is compiled when the `worker-only` feature is disabled. It
//! wires only the hybrid ingress/storage-work router, the `authority_issuer`
//! role, and the direct-upload verification queue consumer, omitting `HubDb`,
//! the request execution shards, `CoordinatorObject`, and `aos-hub-service`'s
//! full Connect/Web/Auth/Indexer runtime.

use worker::{Context, Env, Method, Request, Response, Result, ScheduleContext, ScheduledEvent};

const HUB_DEPLOYMENT_ID: &str = "HUB_DEPLOYMENT_ID";
const HUB_TOPOLOGY: &str = "HUB_TOPOLOGY";
const DEPLOYMENT_ID_PATH: &str = "/.well-known/aos-deployment";

fn require_hybrid_topology(env: &Env) -> Result<()> {
    match env.var(HUB_TOPOLOGY).map(|value| value.to_string()) {
        Ok(value) if value == "hybrid" => Ok(()),
        Err(_) => Err(worker::Error::RustError(format!(
            "{HUB_TOPOLOGY} must be set to hybrid for the lean hybrid Worker build"
        ))),
        Ok(value) => Err(worker::Error::RustError(format!(
            "{HUB_TOPOLOGY} must be hybrid for this Worker artifact; got {value:?}"
        ))),
    }
}

#[worker::event(fetch, respond_with_errors)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    crate::tracinglog::init();

    // Reserved stage objects have no public origin or object-store route.
    // This precedes every Native/service/bucket binding lookup.
    if crate::private_namespace::contains_private_namespace(req.url()?.path()) {
        return Response::error("not found", 404);
    }

    match env
        .var("HUB_RUNTIME_ROLE")
        .ok()
        .map(|role| role.to_string())
        .as_deref()
    {
        Some("authority_issuer") => return crate::hybrid_authority_issuer::fetch(req, &env).await,
        None | Some("hub_executor") => {}
        Some(_) => return Response::error("unknown runtime role", 503),
    }
    if env.secret("HUB_AUTHORITY_ISSUER_SEED").is_ok()
        || env.secret("HUB_AUTHORITY_PUBLISHER_KEY").is_ok()
    {
        return Response::error("ordinary executor contains issuer capability", 503);
    }
    if req.url()?.path() == aos_hub_db::storage_authority::lease::control::ISSUER_CONTROL_PATH {
        return crate::hybrid_authority_issuer::forward(req, &env).await;
    }

    require_hybrid_topology(&env)?;

    if req.url()?.path() == DEPLOYMENT_ID_PATH {
        if !matches!(req.method(), Method::Get | Method::Head) {
            return Response::error("method not allowed", 405);
        }
        let expected = env.var(HUB_DEPLOYMENT_ID)?.to_string();
        let response = crate::hybrid::proxy(req, &env, &ctx).await?;
        if response.status_code() != 200
            || response.headers().get("x-aos-deployment-id")?.as_deref() != Some(expected.as_str())
        {
            return Response::error("hybrid origin deployment mismatch", 503);
        }
        return Ok(response);
    }

    crate::hybrid::fetch(req, &env, &ctx).await
}

#[worker::event(scheduled)]
async fn scheduled(_event: ScheduledEvent, _env: Env, _ctx: ScheduleContext) {
    // Scheduled maintenance runs on the Native control plane in hybrid mode.
}

#[worker::event(queue)]
async fn queue(
    batch: worker::MessageBatch<serde_json::Value>,
    env: Env,
    _ctx: Context,
) -> Result<()> {
    crate::tracinglog::init();
    require_hybrid_topology(&env)?;
    crate::direct_upload::verification::consume(&batch, &env).await
}
