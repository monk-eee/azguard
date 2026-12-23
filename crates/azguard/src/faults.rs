//! Opt-in deterministic fault injection built directly on `azuniverse-faults` (`=0.3.0`).

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderValue, Response, StatusCode, header};
use axum::routing::{delete, get};
use azuniverse_faults::{FaultSpec, Faults, Outcome, RuleSpec};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const MAX_RULE_BODY_BYTES: usize = 32 * 1024;
const CONTENT_TYPE_JSON: &str = "application/json";

/// Builds the `/faults` and `/faults/{id}` admin routes mounted via `Admin::with_routes`.
pub fn faults_admin_router(faults: Arc<Faults>) -> Router {
    let router = Router::new()
        .route(
            "/faults",
            get(list_faults).post(add_fault).delete(clear_faults),
        )
        .route("/faults/{id}", delete(remove_fault))
        .with_state(faults);
    // Startup refuses fault injection on a non-loopback bind.
    crate::admin_ext::guard_writes(router, true)
}

/// Evaluates HTTP fault rules, applying any configured delay and returning an error response
/// if a rule fired.
pub async fn maybe_inject_http_fault(
    faults: Option<&Arc<Faults>>,
    method: &str,
    path: &str,
) -> Option<Response<Body>> {
    let faults = faults?;
    let matched = faults.take_match("entra", method, path).ok()??;
    if matched.action.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(matched.action.delay_ms)).await;
    }
    match matched.action.outcome {
        Outcome::Continue => None,
        Outcome::Respond(spec) => Some(fault_http_response(&spec)),
        Outcome::ResetConnection => Some(fault_http_response(&FaultSpec {
            status: 503,
            error_code: "temporarily_unavailable".to_owned(),
            message: "Azguard injected connection reset fault".to_owned(),
            retry_after_secs: None,
        })),
    }
}

fn fault_http_response(spec: &FaultSpec) -> Response<Body> {
    let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = json_response(
        status,
        &json!({
            "error": spec.error_code,
            "error_description": spec.message
        }),
    );
    if let Some(secs) = spec.retry_after_secs
        && let Ok(val) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

async fn list_faults(State(faults): State<Arc<Faults>>) -> Response<Body> {
    match faults.snapshot() {
        Ok(snap) => json_response(StatusCode::OK, &json!({ "rules": snap.rules })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn add_fault(State(faults): State<Arc<Faults>>, body: Body) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_RULE_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "fault rule body exceeds 32 KiB limit" }),
        );
    };
    let rule: RuleSpec = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid fault rule JSON: {err}") }),
            );
        }
    };
    match faults.add(rule) {
        Ok(id) => json_response(StatusCode::CREATED, &json!({ "id": id })),
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn remove_fault(State(faults): State<Arc<Faults>>, Path(id): Path<u64>) -> Response<Body> {
    match faults.remove(id) {
        Ok(true) => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty())),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("fault rule {id} not found") }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn clear_faults(State(faults): State<Arc<Faults>>) -> Response<Body> {
    match faults.clear() {
        Ok(()) => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty())),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

fn json_response(status: StatusCode, value: &serde_json::Value) -> Response<Body> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_JSON),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
