//! Access-management dashboard (ADR-018): a small web UI and JSON API served by `ergon-mcp`.
//!
//! People with the `ergon:approver` or `ergon:admin` role sign in with their token and can
//! approve or reject the agent's pending actions, engage or release the write kill switch,
//! grant and revoke permissions, and read the audit trail. Agents cannot sign in.
//!
//! Security model:
//! - binds to loopback by default; plain HTTP, so put TLS in front for any remote use;
//! - session id in an `HttpOnly; SameSite=Strict` cookie (30 min idle, 8 h absolute);
//! - every state-changing request must carry `X-Ergon-Request: 1` (blocks cross-site forms);
//! - failed sign-ins are rate-limited; every decision is audited by the gateway;
//! - strict CSP, no external resources, and the UI renders untrusted text (for example the
//!   agent's rationale) as text only.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use sensifai_application::AuthenticationContext;
use sensifai_domain::{PermissionGrant, PermissionSet};

use crate::gateway::{Gateway, ToolError, roles};

const COOKIE: &str = "ergon_session";
const IDLE: Duration = Duration::from_secs(30 * 60);
const ABSOLUTE: Duration = Duration::from_secs(8 * 3600);
const MAX_FAILURES_PER_MINUTE: usize = 5;

const INDEX_HTML: &str = include_str!("dashboard_ui/index.html");
const APP_JS: &str = include_str!("dashboard_ui/app.js");
const APP_CSS: &str = include_str!("dashboard_ui/app.css");
const MARK_SVG: &str = include_str!("dashboard_ui/mark.svg");

struct Session {
    auth: AuthenticationContext,
    created: Instant,
    last_seen: Instant,
}

pub struct DashboardState {
    gateway: Arc<Gateway>,
    sessions: Mutex<BTreeMap<String, Session>>,
    failures: Mutex<VecDeque<Instant>>,
}

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl From<ToolError> for ApiError {
    fn from(e: ToolError) -> Self {
        let status = match e.code {
            "FORBIDDEN" => StatusCode::FORBIDDEN,
            "NOT_FOUND" => StatusCode::NOT_FOUND,
            "UNAUTHENTICATED" | "WRONG_SITE" => StatusCode::UNAUTHORIZED,
            "INVALID_ARGUMENT" => StatusCode::BAD_REQUEST,
            "INVALID_STATE" => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, e.code, e.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"error_code": self.code, "message": self.message})),
        )
            .into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

pub fn router(gateway: Arc<Gateway>) -> Router {
    let state = Arc::new(DashboardState {
        gateway,
        sessions: Mutex::new(BTreeMap::new()),
        failures: Mutex::new(VecDeque::new()),
    });
    Router::new()
        .route(
            "/",
            get(|| async { static_file(INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/app.js",
            get(|| async { static_file(APP_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/app.css",
            get(|| async { static_file(APP_CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/mark.svg",
            get(|| async { static_file(MARK_SVG, "image/svg+xml") }),
        )
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/overview", get(overview))
        .route("/api/assets", get(assets))
        .route("/api/actions", get(actions))
        .route("/api/actions/{id}/approve", post(approve_action))
        .route("/api/actions/{id}/reject", post(reject_action))
        .route("/api/permissions", get(permissions))
        .route("/api/permissions/grants", post(add_grant))
        .route("/api/permissions/grants/{id}", delete(remove_grant))
        .route("/api/permission-changes", get(permission_changes))
        .route("/api/permission-changes/{id}/approve", post(approve_change))
        .route("/api/permission-changes/{id}/reject", post(reject_change))
        .route("/api/kill-switch", post(kill_switch))
        .route("/api/audit", get(audit))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Binds and serves the dashboard until the task is aborted.
pub async fn serve(
    gateway: Arc<Gateway>,
    addr: SocketAddr,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    if !addr.ip().is_loopback() {
        eprintln!(
            "ergon-mcp: WARNING dashboard on non-loopback {addr} over plain HTTP; tokens and \
             session cookies cross the network unencrypted. Put a TLS proxy in front."
        );
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let app = router(gateway);
    Ok(tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("ergon-mcp: dashboard stopped: {e}");
        }
    }))
}

fn static_file(body: &'static str, content_type: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    set(h, "x-frame-options", "DENY");
    set(h, "x-content-type-options", "nosniff");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cache-control", "no-store");
    res
}

// -------------------------------------------------------------------------------------------
// Sessions
// -------------------------------------------------------------------------------------------

fn new_session_id() -> Result<String, ApiError> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", e.to_string()))?;
    Ok(hex::encode(buf))
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
}

impl DashboardState {
    fn auth(&self, headers: &HeaderMap) -> Result<AuthenticationContext, ApiError> {
        let unauth = || {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "UNAUTHENTICATED",
                "please sign in",
            )
        };
        let id = cookie_value(headers).ok_or_else(unauth)?;
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        sessions.retain(|_, s| now - s.last_seen < IDLE && now - s.created < ABSOLUTE);
        let s = sessions.get_mut(&id).ok_or_else(unauth)?;
        s.last_seen = now;
        Ok(s.auth.clone())
    }

    /// For state-changing requests: session plus the anti-CSRF header.
    fn auth_write(&self, headers: &HeaderMap) -> Result<AuthenticationContext, ApiError> {
        if headers.get("x-ergon-request").and_then(|v| v.to_str().ok()) != Some("1") {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "CSRF",
                "missing X-Ergon-Request header",
            ));
        }
        self.auth(headers)
    }
}

#[derive(Deserialize)]
struct LoginBody {
    token: String,
}

async fn login(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let result: Result<Response, ApiError> = async {
        if headers.get("x-ergon-request").and_then(|v| v.to_str().ok()) != Some("1") {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "CSRF",
                "missing X-Ergon-Request header",
            ));
        }
        {
            let mut f = st.failures.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            while f
                .front()
                .is_some_and(|t| now - *t > Duration::from_secs(60))
            {
                f.pop_front();
            }
            if f.len() >= MAX_FAILURES_PER_MINUTE {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "too many failed sign-ins; wait a minute",
                ));
            }
        }
        let auth = match st.gateway.authenticate(&body.token).await {
            Ok(a) => a,
            Err(e) => {
                st.failures
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push_back(Instant::now());
                return Err(e.into());
            }
        };
        if !auth
            .roles
            .iter()
            .any(|r| r == roles::APPROVER || r == roles::ADMIN)
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "the dashboard is for approvers and admins; agents cannot sign in",
            ));
        }
        let id = new_session_id()?;
        let me = me_json(&auth);
        let now = Instant::now();
        st.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                id.clone(),
                Session {
                    auth,
                    created: now,
                    last_seen: now,
                },
            );
        let cookie = format!(
            "{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
            ABSOLUTE.as_secs()
        );
        Ok(([(header::SET_COOKIE, cookie)], Json(me)).into_response())
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn logout(State(st): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie_value(&headers) {
        st.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }
    (
        [(
            header::SET_COOKIE,
            format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

fn me_json(a: &AuthenticationContext) -> Value {
    json!({
        "subject": a.caller_sub,
        "roles": a.roles,
        "is_admin": a.roles.iter().any(|r| r == roles::ADMIN),
        "is_approver": a.roles.iter().any(|r| r == roles::APPROVER),
    })
}

// -------------------------------------------------------------------------------------------
// Read endpoints
// -------------------------------------------------------------------------------------------

async fn overview(State(st): State<Arc<DashboardState>>, headers: HeaderMap) -> ApiResult {
    let me = st.auth(&headers)?;
    let g = &st.gateway;
    let perms = g.permissions_for(&me)?;
    let pending = g.pending_actions(&me)?.len();
    let changes = g.pending_permission_changes(&me)?.len();
    let write_grants = perms.grants().iter().filter(|x| x.tier.is_write()).count();
    Ok(Json(json!({
        "me": me_json(&me),
        "tenant": g.model().tenant,
        "site": g.model().site,
        "write_kill_switch_engaged": perms.write_kill_switch,
        "permissions_digest": g.permissions_digest(),
        "grants": perms.grants().len(),
        "write_grants": write_grants,
        "pending_actions": pending,
        "pending_permission_changes": changes,
    })))
}

async fn assets(State(st): State<Arc<DashboardState>>, headers: HeaderMap) -> ApiResult {
    st.auth(&headers)?;
    let model = st.gateway.model();
    let list: Vec<Value> = model
        .assets()
        .map(|a| {
            json!({
                "path": a.path, "source_id": a.source_id, "description": a.description,
                "safety_system": model.is_safety_system(&a.path), "tags": a.tags,
            })
        })
        .collect();
    Ok(Json(json!({ "assets": list })))
}

async fn actions(State(st): State<Arc<DashboardState>>, headers: HeaderMap) -> ApiResult {
    let me = st.auth(&headers)?;
    Ok(Json(json!({ "actions": st.gateway.actions(&me)? })))
}

async fn permissions(State(st): State<Arc<DashboardState>>, headers: HeaderMap) -> ApiResult {
    let me = st.auth(&headers)?;
    let set = st.gateway.permissions_for(&me)?;
    Ok(Json(json!({
        "grants": set.grants(),
        "write_kill_switch_engaged": set.write_kill_switch,
        "digest": st.gateway.permissions_digest(),
    })))
}

async fn permission_changes(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
) -> ApiResult {
    let me = st.auth(&headers)?;
    Ok(Json(
        json!({ "changes": st.gateway.pending_permission_changes(&me)? }),
    ))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult {
    let me = st.auth(&headers)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    Ok(Json(
        json!({ "records": st.gateway.audit_tail(&me, limit)? }),
    ))
}

// -------------------------------------------------------------------------------------------
// State-changing endpoints
// -------------------------------------------------------------------------------------------

async fn approve_action(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    Ok(Json(
        json!({ "action": st.gateway.approve(&me, &id).await? }),
    ))
}

#[derive(Deserialize)]
struct ReasonBody {
    reason: String,
}

async fn reject_action(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ReasonBody>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "give a reason (1 to 1000 characters)",
        ));
    }
    Ok(Json(
        json!({ "action": st.gateway.reject(&me, &id, reason)? }),
    ))
}

#[derive(Deserialize)]
struct KillSwitchBody {
    engaged: bool,
}

async fn kill_switch(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<KillSwitchBody>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    st.gateway.set_kill_switch(&me, body.engaged)?;
    Ok(Json(json!({ "write_kill_switch_engaged": body.engaged })))
}

#[derive(Deserialize)]
struct AddGrantBody {
    grant: PermissionGrant,
    summary: String,
}

fn rebuild(grants: Vec<PermissionGrant>) -> Result<PermissionSet, ApiError> {
    PermissionSet::new(grants)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", e.to_string()))
}

async fn add_grant(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<AddGrantBody>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    let current = st.gateway.permissions_for(&me)?;
    if current
        .grants()
        .iter()
        .any(|g| g.grant_id == body.grant.grant_id)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DUPLICATE",
            format!("a grant named `{}` already exists", body.grant.grant_id),
        ));
    }
    let mut grants = current.grants().to_vec();
    grants.push(body.grant);
    let set = rebuild(grants)?;
    let summary = format!("add grant: {}", body.summary.trim());
    Ok(Json(
        serde_json::to_value(
            st.gateway
                .replace_permissions_with_summary(&me, set, &summary)?,
        )
        .unwrap_or_default(),
    ))
}

async fn remove_grant(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    let current = st.gateway.permissions_for(&me)?;
    let grants: Vec<_> = current
        .grants()
        .iter()
        .filter(|g| g.grant_id != id)
        .cloned()
        .collect();
    if grants.len() == current.grants().len() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "no such grant",
        ));
    }
    let set = rebuild(grants)?;
    Ok(Json(
        serde_json::to_value(st.gateway.replace_permissions_with_summary(
            &me,
            set,
            &format!("revoke grant {id}"),
        )?)
        .unwrap_or_default(),
    ))
}

async fn approve_change(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    Ok(Json(
        json!({ "digest": st.gateway.approve_permission_change(&me, &id)? }),
    ))
}

async fn reject_change(
    State(st): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let me = st.auth_write(&headers)?;
    st.gateway.reject_permission_change(&me, &id)?;
    Ok(Json(json!({ "ok": true })))
}
