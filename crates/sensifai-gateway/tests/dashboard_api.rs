//! Dashboard HTTP API: sign-in rules, CSRF and session checks, approvals, permissions,
//! kill switch and security headers.

mod support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use sensifai_gateway::dashboard;
use support::*;

struct Client {
    app: axum::Router,
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

impl Client {
    async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        csrf: bool,
        body: Option<Value>,
    ) -> Reply {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        if csrf {
            req = req.header("x-ergon-request", "1");
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn login(&self, token: &str) -> String {
        let r = self
            .send(
                "POST",
                "/api/login",
                None,
                true,
                Some(json!({"token": token})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let set = r
            .headers
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            set.contains("HttpOnly") && set.contains("SameSite=Strict"),
            "{set}"
        );
        set.split(';').next().unwrap().to_string()
    }
}

fn client(h: &Harness) -> Client {
    Client {
        app: dashboard::router(h.gateway.clone()),
    }
}

#[tokio::test]
async fn only_approvers_and_admins_can_sign_in_and_failures_are_rate_limited() {
    let h = Harness::new(demo_permissions());
    let c = client(&h);
    let agent = c
        .send(
            "POST",
            "/api/login",
            None,
            true,
            Some(json!({"token": AGENT_TOKEN})),
        )
        .await;
    assert_eq!(agent.status, StatusCode::FORBIDDEN);

    let no_csrf = c
        .send(
            "POST",
            "/api/login",
            None,
            false,
            Some(json!({"token": APPROVER_A})),
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    for _ in 0..5 {
        let r = c
            .send(
                "POST",
                "/api/login",
                None,
                true,
                Some(json!({"token": "wrong-token-0123456789"})),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let limited = c
        .send(
            "POST",
            "/api/login",
            None,
            true,
            Some(json!({"token": APPROVER_A})),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn reads_need_a_session_and_writes_need_the_csrf_header() {
    let h = Harness::new(demo_permissions());
    let c = client(&h);
    assert_eq!(
        c.send("GET", "/api/overview", None, false, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        c.send(
            "GET",
            "/api/overview",
            Some("ergon_session=forged"),
            false,
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let cookie = c.login(APPROVER_A).await;
    let o = c
        .send("GET", "/api/overview", Some(&cookie), false, None)
        .await;
    assert_eq!(o.status, StatusCode::OK);
    assert_eq!(o.body["site"], "demo-site");
    assert_eq!(o.body["write_kill_switch_engaged"], false);

    let csrf = c
        .send(
            "POST",
            "/api/kill-switch",
            Some(&cookie),
            false,
            Some(json!({"engaged": true})),
        )
        .await;
    assert_eq!(csrf.status, StatusCode::FORBIDDEN);

    c.send("POST", "/api/logout", Some(&cookie), true, None)
        .await;
    assert_eq!(
        c.send("GET", "/api/overview", Some(&cookie), false, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn approver_approves_an_agent_action_through_the_dashboard() {
    let h = Harness::new(demo_permissions());
    let agent = h.login(AGENT_TOKEN).await;
    let out = h
        .gateway
        .call_tool(
            &agent,
            "operate_equipment",
            Some(json!({
            "asset_path": "plant/line1/conveyor1", "operation": {"command": "start"},
            "rationale": "<script>alert(1)</script> restart after jam"})),
        )
        .await
        .unwrap();
    let id = out["action"]["action_id"].as_str().unwrap().to_string();

    let c = client(&h);
    let cookie = c.login(APPROVER_A).await;
    let list = c
        .send("GET", "/api/actions", Some(&cookie), false, None)
        .await;
    assert_eq!(list.body["actions"][0]["state"], "pending_approval");
    // Untrusted text is delivered as data; the UI renders it with textContent.
    assert!(
        list.body["actions"][0]["rationale"]
            .as_str()
            .unwrap()
            .contains("<script>")
    );

    let r = c
        .send(
            "POST",
            &format!("/api/actions/{id}/approve"),
            Some(&cookie),
            true,
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["action"]["state"], "executed");
    assert_eq!(h.plant.executed().len(), 1);

    let audit = c
        .send("GET", "/api/audit?limit=3", Some(&cookie), false, None)
        .await;
    assert_eq!(audit.body["records"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn write_grants_need_a_second_admin_and_approvers_cannot_change_permissions() {
    let h = Harness::new(demo_permissions());
    let c = client(&h);
    let approver = c.login(APPROVER_A).await;
    let carol = c.login(ADMIN).await;
    let dave = c.login(ADMIN_2).await;

    let op_grant = json!({
        "grant": grant("op-oven", "Operate", "plant/line1/oven1", "HumanApproval"),
        "summary": "let the agent stop the oven",
    });
    let r = c
        .send(
            "POST",
            "/api/permissions/grants",
            Some(&approver),
            true,
            Some(op_grant.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = c
        .send(
            "POST",
            "/api/permissions/grants",
            Some(&carol),
            true,
            Some(op_grant.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "pending_second_admin");
    let change = r.body["change"]["change_id"].as_str().unwrap().to_string();

    let own = c
        .send(
            "POST",
            &format!("/api/permission-changes/{change}/approve"),
            Some(&carol),
            true,
            None,
        )
        .await;
    assert_eq!(own.status, StatusCode::FORBIDDEN);
    let ok = c
        .send(
            "POST",
            &format!("/api/permission-changes/{change}/approve"),
            Some(&dave),
            true,
            None,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    let perms = c
        .send("GET", "/api/permissions", Some(&carol), false, None)
        .await;
    assert!(
        perms.body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["grant_id"] == "op-oven")
    );

    let dup = c
        .send(
            "POST",
            "/api/permissions/grants",
            Some(&carol),
            true,
            Some(op_grant),
        )
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);

    // Read-tier grants and revocations apply at once.
    let read = json!({"grant": grant("obs-extra", "Observe", "plant/line1", "Autonomous"), "summary": "x"});
    let r = c
        .send(
            "POST",
            "/api/permissions/grants",
            Some(&carol),
            true,
            Some(read),
        )
        .await;
    assert_eq!(r.body["status"], "applied");
    let r = c
        .send(
            "DELETE",
            "/api/permissions/grants/op-oven",
            Some(&carol),
            true,
            None,
        )
        .await;
    assert_eq!(r.body["status"], "applied");

    // Invalid grants are refused (Engineer without two-person approval).
    let bad = json!({"grant": grant("eng", "Engineer", "plant", "Autonomous"), "summary": "x"});
    let r = c
        .send(
            "POST",
            "/api/permissions/grants",
            Some(&carol),
            true,
            Some(bad),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn approver_engages_kill_switch_but_only_admin_releases_it() {
    let h = Harness::new(demo_permissions());
    let c = client(&h);
    let approver = c.login(APPROVER_A).await;
    let admin = c.login(ADMIN).await;
    let r = c
        .send(
            "POST",
            "/api/kill-switch",
            Some(&approver),
            true,
            Some(json!({"engaged": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = c
        .send(
            "POST",
            "/api/kill-switch",
            Some(&approver),
            true,
            Some(json!({"engaged": false})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c
        .send(
            "POST",
            "/api/kill-switch",
            Some(&admin),
            true,
            Some(json!({"engaged": false})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn pages_carry_strict_security_headers() {
    let h = Harness::new(demo_permissions());
    let c = client(&h);
    let r = c.send("GET", "/", None, false, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let csp = r
        .headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert_eq!(r.headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(r.headers.get("cache-control").unwrap(), "no-store");
}
