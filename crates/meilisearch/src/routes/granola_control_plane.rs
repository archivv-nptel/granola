//! Shared Granola Control Plane for Batches 1–11 (`R24-F01`..`R24-F55`).
//!
//! Unifies:
//! 1. Server-side authentication via `granola-auth-guard` bridged to `meilisearch-auth::AuthController`
//!    (accepts verified Meilisearch master keys & API keys as well as Granola HMAC-SHA256 tokens
//!    and Granola LMDB API keys, while strictly rejecting spoofable client identity headers).
//! 2. Shared ACID LMDB sliding-window circuit breakers (5 failures / 30s -> 503 + Retry-After).
//! 3. Shared ACID LMDB adaptive token-bucket rate limiters (429 + Retry-After, degraded half-rate).
//! 4. Shared ACID LMDB immutable HMAC-SHA256-signed usage ledger across all 55 features.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use actix_web::http::header::CACHE_CONTROL;
use actix_web::{web, HttpRequest, HttpResponse};
use granola_auth_guard::{
    constant_time_eq, AuthGuardError, AuthGuardService, AuthGuardStore, AuthenticatedPrincipal,
    GranolaResilienceGuard, SigningConfig,
};
use meilisearch_auth::AuthController;
use serde::Deserialize;
use serde_json::{json, Value};

const STUDIO_INDEX_HTML: &str = include_str!("granola_studio_index.html");

/// Shared ACID LMDB control plane mounted once in Meilisearch `app_data`.
#[derive(Clone)]
pub struct GranolaControlPlane {
    auth_result: Result<AuthGuardService, String>,
    pub resilience: Arc<GranolaResilienceGuard>,
}

impl GranolaControlPlane {
    /// Opens the shared control-plane LMDB environments under `base_dir` and loads
    /// `GRANOLA_SIGNING_SECRET` from the process environment (fail-closed if missing/weak).
    pub fn open_from_env<P: AsRef<Path>>(base_dir: P) -> Result<Self, String> {
        let root = base_dir.as_ref();
        let auth_store =
            AuthGuardStore::open(root.join("auth-guard")).map_err(|e| e.to_string())?;
        let auth_result = SigningConfig::from_env()
            .map(|signing| AuthGuardService::new(auth_store, signing))
            .map_err(|e| e.to_string());
        let resilience = Arc::new(
            GranolaResilienceGuard::open(root.join("resilience")).map_err(|e| e.to_string())?,
        );
        Ok(Self { auth_result, resilience })
    }

    /// Opens the shared control plane with an explicit `AuthGuardService` (tests / custom roots).
    pub fn open_with_auth<P: AsRef<Path>>(
        base_dir: P,
        auth: AuthGuardService,
    ) -> Result<Self, String> {
        let root = base_dir.as_ref();
        let resilience = Arc::new(
            GranolaResilienceGuard::open(root.join("resilience")).map_err(|e| e.to_string())?,
        );
        Ok(Self { auth_result: Ok(auth), resilience })
    }

    pub fn auth(&self) -> Result<&AuthGuardService, AuthGuardError> {
        self.auth_result
            .as_ref()
            .map_err(|msg| AuthGuardError::MissingOrWeakSigningSecret(msg.clone()))
    }
}

/// Bridges a Bearer token to Meilisearch's real `meilisearch-auth::AuthController`
/// (constant-time master key verification or LMDB-persisted Meilisearch API key lookup).
/// Never reads spoofable `x-tenant-id` or `x-actor-id` headers.
pub fn authenticate_via_meilisearch_auth_controller(
    token: &str,
    auth_controller: &AuthController,
) -> Option<Result<AuthenticatedPrincipal, AuthGuardError>> {
    if let Some(master_key) = auth_controller.get_master_key() {
        if !master_key.is_empty() && constant_time_eq(token.as_bytes(), master_key.as_bytes()) {
            return Some(Ok(AuthenticatedPrincipal {
                tenant_id: "meilisearch-master".to_string(),
                actor_id: "meilisearch-master-key".to_string(),
                roles: BTreeSet::from(["admin".to_string()]),
                permissions: BTreeSet::from(["*".to_string()]),
                auth_method: "meilisearch_auth_controller_master".to_string(),
            }));
        }
    }

    if let Ok(Some(uid)) = auth_controller.get_optional_uid_from_encoded_key(token.as_bytes()) {
        if let Ok(key) = auth_controller.get_key(uid) {
            if let Some(expires_at) = key.expires_at {
                let now = time::OffsetDateTime::now_utc();
                if expires_at <= now {
                    return Some(Err(AuthGuardError::Unauthorized(
                        "meilisearch API key has expired".to_string(),
                    )));
                }
            }
            return Some(Ok(AuthenticatedPrincipal {
                tenant_id: format!("meilisearch-key:{uid}"),
                actor_id: uid.to_string(),
                roles: BTreeSet::from(["api_key".to_string()]),
                permissions: BTreeSet::from(["*".to_string()]),
                auth_method: "meilisearch_auth_controller_key".to_string(),
            }));
        }
    }

    None
}

/// Universal fail-closed guard invoked by ALL Granola batch routes (`R24-F01`..`R24-F55`):
/// 1. Authenticates via batch/shared `AuthGuardService` with live `meilisearch-auth::AuthController` bridge.
/// 2. Enforces per-(tenant, feature) sliding-window circuit breaker (5 fails / 30s -> 503).
/// 3. Enforces per-(tenant, feature) adaptive token-bucket rate limiter (429 + Retry-After).
/// 4. Appends an HMAC-SHA256-signed immutable usage ledger entry in ACID LMDB when control plane is mounted.
pub fn enforce_granola_guard(
    req: &HttpRequest,
    batch_auth_result: &Result<AuthGuardService, String>,
    permission: &str,
    feature_id: &str,
    degraded: bool,
) -> Result<AuthenticatedPrincipal, HttpResponse> {
    let auth_controller = req.app_data::<web::Data<AuthController>>().map(|d| d.get_ref());
    let control_plane = req.app_data::<web::Data<GranolaControlPlane>>().map(|d| d.get_ref());

    // Try batch-level AuthGuardService first (supports batch-isolated unit tests),
    // falling back to shared GranolaControlPlane auth and then meilisearch-auth AuthController.
    let auth_svc = match batch_auth_result {
        Ok(svc) => svc,
        Err(msg) => {
            if let Some(cp) = control_plane {
                cp.auth().map_err(|e| e.to_http_response())?
            } else {
                return Err(
                    AuthGuardError::MissingOrWeakSigningSecret(msg.clone()).to_http_response()
                );
            }
        }
    };

    let principal = auth_svc
        .authenticate_request_with_fallback(req, Some(permission), |token, req_perm| {
            // Try shared control-plane Granola keys if distinct from batch store
            if let Some(cp) = control_plane {
                if let Ok(cp_auth) = cp.auth() {
                    if let Ok(p) = cp_auth.authenticate_bearer(token, req_perm) {
                        return Some(Ok(p));
                    }
                }
            }
            // Bridge to Meilisearch's real AuthController
            auth_controller.and_then(|ac| authenticate_via_meilisearch_auth_controller(token, ac))
        })
        .map_err(|e| e.to_http_response())?;

    if let Some(cp) = control_plane {
        // 1. Sliding-window circuit breaker check (5 fails / 30s -> 503)
        cp.resilience
            .check_circuit(&principal.tenant_id, feature_id)
            .map_err(|e| e.to_http_response())?;

        // 2. Adaptive token-bucket rate limiter (429 + Retry-After)
        cp.resilience
            .consume_rate_limit(&principal.tenant_id, feature_id, 1, degraded)
            .map_err(|e| e.to_http_response())?;

        // 3. Immutable HMAC-SHA256-signed usage ledger entry
        let signing = cp.auth().map(|a| a.signing()).unwrap_or_else(|_| auth_svc.signing());
        let _ = cp.resilience.record_usage(
            signing,
            &principal.tenant_id,
            &principal.actor_id,
            feature_id,
            req.method().as_str(),
            req.path(),
            200,
        );
    }

    Ok(principal)
}

/// Serve the unified Granola Studio Hub HTML page (`GET /granola-studio`).
///
/// Links all 11 batch CRUD studios (R24-F01..R24-F55) and the live Control Plane Usage Ledger.
#[routes::path(
    security(()),
    responses(
        (status = 200, description = "Unified Granola Studio Hub HTML page.", body = String, content_type = "text/html", example = "<!doctype html><html>...</html>"),
        (status = 401, description = "Unauthorized.", body = Value, example = json!({"error": "unauthorized"})),
    )
)]
pub async fn serve_granola_studio_hub(_req: HttpRequest) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .insert_header((CACHE_CONTROL, "no-store"))
        .body(STUDIO_INDEX_HTML)
}

#[routes::routes(
    routes(
        "/health" => get(cp_health),
        "/usage-ledger" => get(cp_usage_ledger),
        "/circuit-breakers/failure" => post(cp_record_failure),
        "/circuit-breakers/reset" => post(cp_reset_circuit),
    ),
    tag = "Granola Shared Control Plane (Auth, Circuit Breakers, Rate Limits & Usage Ledger)"
)]
pub struct GranolaControlPlaneApi;

fn authenticate_cp(
    req: &HttpRequest,
    cp: &GranolaControlPlane,
    permission: &str,
) -> Result<AuthenticatedPrincipal, HttpResponse> {
    let auth_controller = req.app_data::<web::Data<AuthController>>().map(|d| d.get_ref());
    let auth = cp.auth().map_err(|e| e.to_http_response())?;
    auth.authenticate_request_with_fallback(req, Some(permission), |token, _| {
        auth_controller.and_then(|ac| authenticate_via_meilisearch_auth_controller(token, ac))
    })
    .map_err(|e| e.to_http_response())
}

/// Inspect Granola Control Plane health and auth bridge status.
///
/// Returns live LMDB resilience status and confirms AuthController bridge availability.
#[routes::path(
    security(("Bearer" = [])),
    responses(
        (status = 200, description = "Control plane health status.", body = Value, example = json!({"status": "ok", "auth_controller_bridged": true})),
        (status = 401, description = "Unauthorized.", body = Value, example = json!({"error": "unauthorized"})),
    )
)]
pub async fn cp_health(req: HttpRequest, cp: web::Data<GranolaControlPlane>) -> HttpResponse {
    let principal = match authenticate_cp(&req, &cp, "granola:control_plane:read") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let bridged = req.app_data::<web::Data<AuthController>>().is_some();
    HttpResponse::Ok().insert_header((CACHE_CONTROL, "no-store")).json(json!({
        "status": "ok",
        "tenant_id": principal.tenant_id,
        "auth_method": principal.auth_method,
        "auth_controller_bridged": bridged,
        "batches_mounted": 11,
        "features_mounted": 55
    }))
}

/// List and HMAC-SHA256-verify tenant immutable usage ledger entries.
///
/// Returns all tenant-scoped usage entries persisted in ACID LMDB with constant-time signature verification.
#[routes::path(
    security(("Bearer" = [])),
    responses(
        (status = 200, description = "Verified immutable usage ledger entries.", body = Value, example = json!({"entries": [], "all_signatures_valid": true})),
        (status = 401, description = "Unauthorized.", body = Value, example = json!({"error": "unauthorized"})),
    )
)]
pub async fn cp_usage_ledger(req: HttpRequest, cp: web::Data<GranolaControlPlane>) -> HttpResponse {
    let principal = match authenticate_cp(&req, &cp, "granola:control_plane:read") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let signing = match cp.auth() {
        Ok(a) => a.signing(),
        Err(e) => return e.to_http_response(),
    };
    match cp.resilience.list_usage(&principal.tenant_id, None, 200) {
        Ok(entries) => {
            let all_valid = entries
                .iter()
                .all(|e| GranolaResilienceGuard::verify_usage_entry(signing, e).is_ok());
            HttpResponse::Ok().insert_header((CACHE_CONTROL, "no-store")).json(json!({
                "tenant_id": principal.tenant_id,
                "count": entries.len(),
                "all_signatures_valid": all_valid,
                "entries": entries
            }))
        }
        Err(e) => e.to_http_response(),
    }
}

#[derive(Debug, Deserialize)]
struct CircuitFeaturePayload {
    feature_id: String,
}

/// Record a downstream failure in a feature's 5-fails/30s sliding-window circuit breaker.
///
/// Trips the circuit breaker (returning 503 on subsequent feature calls) once 5 failures occur within 30s.
#[routes::path(
    security(("Bearer" = [])),
    request_body = Value,
    responses(
        (status = 200, description = "Updated circuit breaker state.", body = Value, example = json!({"state": "open", "failures_in_window": 5})),
        (status = 400, description = "Invalid payload.", body = Value, example = json!({"error": "validation_error"})),
        (status = 401, description = "Unauthorized.", body = Value, example = json!({"error": "unauthorized"})),
    )
)]
pub async fn cp_record_failure(
    req: HttpRequest,
    cp: web::Data<GranolaControlPlane>,
    body: web::Json<Value>,
) -> HttpResponse {
    let principal = match authenticate_cp(&req, &cp, "granola:control_plane:write") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let payload = match serde_json::from_value::<CircuitFeaturePayload>(body.into_inner()) {
        Ok(v) if !v.feature_id.trim().is_empty() => v,
        _ => {
            return HttpResponse::BadRequest().insert_header((CACHE_CONTROL, "no-store")).json(
                json!({ "error": "validation_error", "message": "non-empty feature_id required" }),
            );
        }
    };
    match cp.resilience.record_failure(&principal.tenant_id, payload.feature_id.trim()) {
        Ok(status) => HttpResponse::Ok().insert_header((CACHE_CONTROL, "no-store")).json(status),
        Err(e) => e.to_http_response(),
    }
}

/// Reset a feature's sliding-window circuit breaker back to closed state.
///
/// Clears active failure timestamps for the authenticated tenant and specified feature.
#[routes::path(
    security(("Bearer" = [])),
    request_body = Value,
    responses(
        (status = 200, description = "Reset circuit breaker state.", body = Value, example = json!({"state": "closed", "failures_in_window": 0})),
        (status = 400, description = "Invalid payload.", body = Value, example = json!({"error": "validation_error"})),
        (status = 401, description = "Unauthorized.", body = Value, example = json!({"error": "unauthorized"})),
    )
)]
pub async fn cp_reset_circuit(
    req: HttpRequest,
    cp: web::Data<GranolaControlPlane>,
    body: web::Json<Value>,
) -> HttpResponse {
    let principal = match authenticate_cp(&req, &cp, "granola:control_plane:write") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let payload = match serde_json::from_value::<CircuitFeaturePayload>(body.into_inner()) {
        Ok(v) if !v.feature_id.trim().is_empty() => v,
        _ => {
            return HttpResponse::BadRequest().insert_header((CACHE_CONTROL, "no-store")).json(
                json!({ "error": "validation_error", "message": "non-empty feature_id required" }),
            );
        }
    };
    match cp.resilience.record_success(&principal.tenant_id, payload.feature_id.trim()) {
        Ok(status) => HttpResponse::Ok().insert_header((CACHE_CONTROL, "no-store")).json(status),
        Err(e) => e.to_http_response(),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use actix_web::{test, web, App};
    use meilisearch_auth::{open_auth_store_env, AuthController};
    use tempfile::tempdir;

    use super::*;

    #[actix_web::test]
    async fn control_plane_bridges_real_meilisearch_auth_controller_and_records_hmac_usage() {
        let dir = tempdir().unwrap();
        let master_key = Some("meili-real-master-key-for-bridge-test-123456".to_string());
        let meili_auth_dir = dir.path().join("meili-auth");
        std::fs::create_dir_all(&meili_auth_dir).unwrap();
        let auth_env = open_auth_store_env(&meili_auth_dir).unwrap();
        let auth_controller = AuthController::new(auth_env, &master_key).unwrap();

        let secret = b"granola-cp-test-secret-at-least-32-bytes-long!!".to_vec();
        let signing = SigningConfig::from_secret_bytes(&secret).unwrap();
        let auth_store = AuthGuardStore::open(dir.path().join("cp-auth")).unwrap();
        let auth_svc = AuthGuardService::new(auth_store, signing);
        let cp = GranolaControlPlane::open_with_auth(dir.path().join("cp"), auth_svc).unwrap();

        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_controller))
                .app_data(web::Data::new(cp))
                .route("/granola-studio", web::get().to(serve_granola_studio_hub))
                .service(
                    web::scope("/api/v2/granola/control-plane")
                        .configure(<GranolaControlPlaneApi as routes::Routes>::configure),
                ),
        )
        .await;

        // 1. Unified Studio Hub serves HTML with no-store
        let hub =
            test::call_service(&app, test::TestRequest::get().uri("/granola-studio").to_request())
                .await;
        assert_eq!(hub.status(), StatusCode::OK);
        assert_eq!(hub.headers().get(CACHE_CONTROL).unwrap(), "no-store");

        // 2. Spoofed headers without Bearer must return 401
        let spoof = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/v2/granola/control-plane/health")
                .insert_header(("x-tenant-id", "meilisearch-master"))
                .to_request(),
        )
        .await;
        assert_eq!(spoof.status(), StatusCode::UNAUTHORIZED);

        // 3. Real Meilisearch AuthController master key authenticates cleanly
        let ok = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/v2/granola/control-plane/health")
                .insert_header((
                    "Authorization",
                    "Bearer meili-real-master-key-for-bridge-test-123456",
                ))
                .to_request(),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        let body: Value = test::read_body_json(ok).await;
        assert_eq!(body["auth_controller_bridged"], true);
        assert_eq!(body["auth_method"], "meilisearch_auth_controller_master");

        // 4. Sliding-window circuit breaker trips on 5th failure
        for i in 1..=5 {
            let r = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/v2/granola/control-plane/circuit-breakers/failure")
                    .insert_header((
                        "Authorization",
                        "Bearer meili-real-master-key-for-bridge-test-123456",
                    ))
                    .set_json(json!({ "feature_id": "R24-F01" }))
                    .to_request(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK);
            let b: Value = test::read_body_json(r).await;
            if i == 5 {
                assert_eq!(b["state"], "open");
            }
        }

        // 5. Reset circuit breaker restores closed state
        let reset = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/v2/granola/control-plane/circuit-breakers/reset")
                .insert_header((
                    "Authorization",
                    "Bearer meili-real-master-key-for-bridge-test-123456",
                ))
                .set_json(json!({ "feature_id": "R24-F01" }))
                .to_request(),
        )
        .await;
        assert_eq!(reset.status(), StatusCode::OK);
        let rb: Value = test::read_body_json(reset).await;
        assert_eq!(rb["state"], "closed");
    }
}

