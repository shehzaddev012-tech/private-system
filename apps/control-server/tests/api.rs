//! End-to-end tests against an in-process control server and a real PostgreSQL.

mod common;

use common::*;
use futures::{SinkExt, StreamExt};
use harbor_crypto::Identity;
use harbor_proto::{
    api::{TokenResponse, CLIENT_SIGNATURE_HEADER},
    ws::{device_challenge_message, DeviceClientMessage, DeviceServerMessage},
    Features, PROTOCOL_VERSION,
};
use reqwest::Method;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn bootstrap_invite_and_full_login_flow() {
    let app = TestApp::spawn().await;
    let invite = app.bootstrap_admin().await;

    // Second bootstrap is refused once an admin exists.
    assert!(
        harbor_control::bootstrap::create_first_admin(&app.db, "x@harbor.test", "X")
            .await
            .is_err()
    );

    // Weak password rejected, invite still usable; then accepted.
    let r = app.accept_invite(&invite, "short").await;
    assert_eq!(r.status(), 400);
    assert_eq!(error_code(r).await, "validation");
    // That attempt consumed nothing? The invite is consumed inside the transaction that failed, so it rolled back.
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);
    let r = app.accept_invite(&invite, PASSWORD).await;
    assert_eq!(r.status(), 401);
    assert_eq!(error_code(r).await, "invite_invalid");

    // Before login completes, nothing works.
    let r = app.http.get(app.url("/me")).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let identity = Identity::generate();
    let mut secret = None;
    let session = app
        .login(ADMIN_EMAIL, PASSWORD, &mut secret, &identity)
        .await;
    assert!(secret.is_some(), "admin must enrol TOTP on first login");

    let me = body_json(session.get(&app, "/me").await).await;
    assert_eq!(me["user"]["email"], ADMIN_EMAIL);
    assert_eq!(me["user"]["role"], "admin");
    assert_eq!(me["user"]["totp_enabled"], true);
    assert_eq!(me["client_device_id"], session.client_device_id.to_string());

    // Returning login on the same machine uses TOTP verify, not setup.
    let again = app
        .login(ADMIN_EMAIL, PASSWORD, &mut secret, &identity)
        .await;
    assert_eq!(
        again.client_device_id, session.client_device_id,
        "same key => same client device"
    );

    // Wrong password is rejected uniformly.
    let r = app
        .post_json(
            "/auth/login",
            &json!({ "email": ADMIN_EMAIL, "password": "nope-nope-nope" }),
        )
        .await;
    assert_eq!(r.status(), 401);
    assert_eq!(error_code(r).await, "invalid_credentials");
    let r = app
        .post_json(
            "/auth/login",
            &json!({ "email": "ghost@harbor.test", "password": PASSWORD }),
        )
        .await;
    assert_eq!(error_code(r).await, "invalid_credentials");

    // Audit trail exists for the flow.
    let audit = body_json(session.get(&app, "/audit?limit=50").await).await;
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for expected in [
        "user.bootstrap_admin",
        "user.invite_accepted",
        "user.totp_enrolled",
        "login.success",
    ] {
        assert!(
            actions.contains(&expected),
            "missing {expected} in {actions:?}"
        );
    }
}

#[tokio::test]
async fn mutations_require_a_valid_fresh_client_signature() {
    let app = TestApp::spawn().await;
    let (admin, identity, _) = app.admin_session().await;
    let body = json!({ "email": "dev@harbor.test", "display_name": "Dev", "role": "developer" });

    // No signature header.
    let r = app
        .http
        .post(app.url("/users"))
        .bearer_auth(&admin.access)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(error_code(r).await, "signature_required");

    // Signed by a different key.
    let other = Identity::generate();
    let bytes = serde_json::to_vec(&body).unwrap();
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let msg = harbor_proto::api::client_signature_message(
        "POST",
        "/v1/users",
        ts,
        &data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(&bytes)),
    );
    let bad = harbor_proto::api::format_client_signature(ts, &other.sign(&msg));
    let r = app
        .http
        .post(app.url("/users"))
        .bearer_auth(&admin.access)
        .header(CLIENT_SIGNATURE_HEADER, bad)
        .header("content-type", "application/json")
        .body(bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await, "signature_invalid");

    // Stale timestamp.
    let old = ts - 3600;
    let msg = harbor_proto::api::client_signature_message(
        "POST",
        "/v1/users",
        old,
        &data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(&bytes)),
    );
    let stale = harbor_proto::api::format_client_signature(old, &identity.sign(&msg));
    let r = app
        .http
        .post(app.url("/users"))
        .bearer_auth(&admin.access)
        .header(CLIENT_SIGNATURE_HEADER, stale)
        .header("content-type", "application/json")
        .body(bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await, "signature_stale");

    // Valid signature works once; replaying the exact header is refused.
    let good = admin.sign_header(&Method::POST, "/v1/users", &bytes);
    let r = app
        .http
        .post(app.url("/users"))
        .bearer_auth(&admin.access)
        .header(CLIENT_SIGNATURE_HEADER, &good)
        .header("content-type", "application/json")
        .body(bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let r = app
        .http
        .post(app.url("/users"))
        .bearer_auth(&admin.access)
        .header(CLIENT_SIGNATURE_HEADER, &good)
        .header("content-type", "application/json")
        .body(bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(error_code(r).await, "signature_replayed");

    // Reads need no signature.
    assert_eq!(admin.get(&app, "/users").await.status(), 200);
}

#[tokio::test]
async fn roles_are_enforced_and_developers_only_see_granted_devices() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let (dev, _, _) = developer_session(&app, &admin, "dev@harbor.test").await;

    assert_eq!(dev.get(&app, "/users").await.status(), 403);
    assert_eq!(dev.get(&app, "/audit").await.status(), 403);
    assert_eq!(
        dev.post(&app, "/groups", &json!({ "name": "x" }))
            .await
            .status(),
        403
    );

    // Enrol a device as admin.
    let tok = body_json(
        admin
            .post(
                &app,
                "/devices/enrollment-tokens",
                &json!({ "name_hint": "build-box" }),
            )
            .await,
    )
    .await;
    let host = Identity::generate();
    let r = app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": host.public(), "hw_info": { "hostname": "BUILD01" }, "agent_version": "0.1.0" })).await;
    assert_eq!(r.status(), 201);
    let enrolled = body_json(r).await;
    let device_id = enrolled["device_id"].as_str().unwrap().to_owned();
    assert_eq!(enrolled["policy"]["consent"], "ask_allow_on_timeout");
    assert_eq!(enrolled["control_keys"].as_array().unwrap().len(), 3);

    // Token is single-use.
    let r = app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": Identity::generate().public(), "hw_info": {}, "agent_version": "0.1.0" })).await;
    assert_eq!(error_code(r).await, "enrollment_token_invalid");

    // Developer sees nothing; admin sees it offline.
    assert_eq!(
        body_json(dev.get(&app, "/devices").await)
            .await
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        dev.get(&app, &format!("/devices/{device_id}"))
            .await
            .status(),
        404
    );
    let list = body_json(admin.get(&app, "/devices").await).await;
    assert_eq!(list[0]["name"], "build-box");
    assert_eq!(list[0]["online"], false);
    assert_eq!(
        list[0]["my_features"].as_array().unwrap().len(),
        6,
        "admin has everything"
    );

    // Grant view+control without may_control => visible, view-only.
    let g = body_json(
        admin
            .post(
                &app,
                "/grants",
                &json!({
                    "subject": { "type": "user", "user_id": dev.user_id },
                    "object": { "type": "device", "device_id": device_id },
                    "features": ["view", "control"], "may_control": false
                }),
            )
            .await,
    )
    .await;
    let d = body_json(dev.get(&app, &format!("/devices/{device_id}")).await).await;
    assert_eq!(d["my_features"], json!(["view", "control"]));
    assert_eq!(d["my_may_control"], false);

    // Device policy caps features.
    let r = admin.patch(&app, &format!("/devices/{device_id}"), &json!({ "policy": {
        "consent": "ask_required", "consent_timeout_s": 30, "concurrency": "single_controller", "input_lease_ms": 750,
        "local_priority": true, "features_allowed": ["view"], "max_file_mb": 100, "session_ttl_s": 3600 } })).await;
    assert_eq!(r.status(), 200);
    let d = body_json(dev.get(&app, &format!("/devices/{device_id}")).await).await;
    assert_eq!(d["my_features"], json!(["view"]));

    // Revoking the grant hides the device again.
    assert_eq!(
        admin
            .delete(&app, &format!("/grants/{}", g["id"].as_str().unwrap()))
            .await
            .status(),
        204
    );
    assert_eq!(
        body_json(dev.get(&app, "/devices").await)
            .await
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Group grant by role.
    let grp = body_json(
        admin
            .post(
                &app,
                "/groups",
                &json!({ "name": "CI", "description": "build machines" }),
            )
            .await,
    )
    .await;
    assert_eq!(
        admin
            .patch(
                &app,
                &format!("/devices/{device_id}"),
                &json!({ "group_id": grp["id"] })
            )
            .await
            .status(),
        200
    );
    assert_eq!(admin.post(&app, "/grants", &json!({
        "subject": { "type": "role", "role": "developer" }, "object": { "type": "group", "group_id": grp["id"] }, "features": ["view"] })).await.status(), 201);
    assert_eq!(
        body_json(dev.get(&app, "/devices").await)
            .await
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Grants to admins are pointless and refused; invalid policy refused.
    let r = admin.post(&app, "/grants", &json!({ "subject": { "type": "role", "role": "admin" }, "object": { "type": "group", "group_id": grp["id"] }, "features": ["view"] })).await;
    assert_eq!(r.status(), 400);
    let r = admin.patch(&app, &format!("/devices/{device_id}"), &json!({ "policy": {
        "consent": "unattended", "consent_timeout_s": 1, "concurrency": "exclusive", "input_lease_ms": 750,
        "local_priority": true, "features_allowed": ["view"], "max_file_mb": 100, "session_ttl_s": 3600 } })).await;
    assert_eq!(r.status(), 400);
}

async fn ws_recv(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Option<DeviceServerMessage> {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("ws message in time")?
        {
            Ok(Message::Text(t)) => {
                return Some(serde_json::from_str(t.as_str()).expect("server message"))
            }
            Ok(Message::Close(_)) => return None,
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

async fn ws_send(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    m: &DeviceClientMessage,
) {
    ws.send(Message::Text(serde_json::to_string(m).unwrap().into()))
        .await
        .unwrap();
}

#[tokio::test]
async fn device_channel_challenge_presence_policy_push_and_revocation() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let tok = body_json(
        admin
            .post(&app, "/devices/enrollment-tokens", &json!({}))
            .await,
    )
    .await;
    let host = Identity::generate();
    let enrolled = body_json(app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": host.public(), "hw_info": { "hostname": "WS01" }, "agent_version": "0.1.0" })).await).await;
    let device_id: uuid::Uuid = serde_json::from_value(enrolled["device_id"].clone()).unwrap();
    assert_eq!(
        body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await["name"],
        "WS01"
    );

    // Wrong key is refused and logged.
    let (mut ws, _) = tokio_tungstenite::connect_async(app.ws_url("/ws/device"))
        .await
        .unwrap();
    let Some(DeviceServerMessage::Challenge {
        nonce, server_name, ..
    }) = ws_recv(&mut ws).await
    else {
        panic!("expected challenge")
    };
    assert_eq!(server_name, "harbor.test");
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let forged = Identity::generate().sign(&device_challenge_message(&nonce, &server_name, ts));
    ws_send(
        &mut ws,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp: ts,
            signature: forged.to_vec(),
        },
    )
    .await;
    assert!(
        matches!(ws_recv(&mut ws).await, Some(DeviceServerMessage::Error { code, .. }) if code == "auth_failed")
    );
    let events = body_json(admin.get(&app, "/security-events").await).await;
    assert!(events["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "device.auth_failed"));

    // Correct key: auth_ok carries the policy, device becomes online.
    let (mut ws, _) = tokio_tungstenite::connect_async(app.ws_url("/ws/device"))
        .await
        .unwrap();
    let Some(DeviceServerMessage::Challenge {
        nonce, server_name, ..
    }) = ws_recv(&mut ws).await
    else {
        panic!("expected challenge")
    };
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let sig = host.sign(&device_challenge_message(&nonce, &server_name, ts));
    ws_send(
        &mut ws,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp: ts,
            signature: sig.to_vec(),
        },
    )
    .await;
    let Some(DeviceServerMessage::AuthOk {
        device_id: d,
        policy,
        heartbeat_interval_s,
        ..
    }) = ws_recv(&mut ws).await
    else {
        panic!("expected auth_ok")
    };
    assert_eq!(d, device_id);
    assert_eq!(policy.features_allowed, Features::ALL);
    assert_eq!(heartbeat_interval_s, 1);
    ws_send(
        &mut ws,
        &DeviceClientMessage::Hello {
            agent_version: "0.1.1".into(),
            os_build: "10.0.26100".into(),
            hw_info: json!({ "cpu": "x" }),
            capabilities: vec!["video.h264".into()],
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let d = body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await;
    assert_eq!(d["online"], true);
    assert_eq!(d["agent_version"], "0.1.1");
    assert_eq!(d["hw_info"]["os_build"], "10.0.26100");
    let stats = body_json(admin.get(&app, "/stats/overview").await).await;
    assert_eq!(stats["devices_online"], 1);

    // Policy change is pushed live.
    let new_policy = json!({ "consent": "unattended", "consent_timeout_s": 30, "concurrency": "shared_control", "input_lease_ms": 500,
        "local_priority": false, "features_allowed": ["view", "control"], "max_file_mb": 10, "session_ttl_s": 3600 });
    assert_eq!(
        admin
            .patch(
                &app,
                &format!("/devices/{device_id}"),
                &json!({ "policy": new_policy })
            )
            .await
            .status(),
        200
    );
    let Some(DeviceServerMessage::PolicyUpdate { policy }) = ws_recv(&mut ws).await else {
        panic!("expected policy_update")
    };
    assert_eq!(policy.features_allowed, Features::VIEW | Features::CONTROL);
    assert_eq!(policy.input_lease_ms, 500);

    // Heartbeats keep presence alive past the TTL (3 s in tests).
    for _ in 0..4 {
        ws_send(
            &mut ws,
            &DeviceClientMessage::Heartbeat {
                active_sessions: 0,
                stats: json!({}),
            },
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    }
    assert_eq!(
        body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await["online"],
        true
    );

    // Revocation: host is told, socket closes, device is revoked and offline.
    assert_eq!(
        admin
            .delete(&app, &format!("/devices/{device_id}"))
            .await
            .status(),
        204
    );
    assert!(matches!(
        ws_recv(&mut ws).await,
        Some(DeviceServerMessage::Revoked { .. })
    ));
    assert!(
        ws_recv(&mut ws).await.is_none(),
        "server closes after revoked"
    );
    let d = body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await;
    assert_eq!(d["status"], "revoked");
    assert_eq!(d["online"], false);
    assert_eq!(
        admin.get(&app, "/devices?status=revoked").await.status(),
        200
    );

    // A revoked device cannot authenticate again.
    let (mut ws, _) = tokio_tungstenite::connect_async(app.ws_url("/ws/device"))
        .await
        .unwrap();
    let Some(DeviceServerMessage::Challenge {
        nonce, server_name, ..
    }) = ws_recv(&mut ws).await
    else {
        panic!("expected challenge")
    };
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let sig = host.sign(&device_challenge_message(&nonce, &server_name, ts));
    ws_send(
        &mut ws,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp: ts,
            signature: sig.to_vec(),
        },
    )
    .await;
    assert!(
        matches!(ws_recv(&mut ws).await, Some(DeviceServerMessage::Error { code, .. }) if code == "auth_failed")
    );
}

/// An admin's session request is pushed to the online host, which answers with the
/// hub ID and password the caller gets back; the device can also decline.
#[tokio::test]
async fn session_request_is_pushed_and_answered() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let tok = body_json(
        admin
            .post(&app, "/devices/enrollment-tokens", &json!({}))
            .await,
    )
    .await;
    let host = Identity::generate();
    let enrolled = body_json(app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": host.public(), "hw_info": {}, "agent_version": "0.1.0" })).await).await;
    let device_id: uuid::Uuid = serde_json::from_value(enrolled["device_id"].clone()).unwrap();

    // A request against an offline device is refused right away. (Distinct bodies:
    // the client-signature replay guard treats same path + same body + same second
    // as the same request, which two of these legitimately-separate calls would be.)
    assert_eq!(
        admin
            .post(
                &app,
                &format!("/devices/{device_id}/sessions"),
                &json!({ "nonce": "offline-check" }),
            )
            .await
            .status(),
        409
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(app.ws_url("/ws/device"))
        .await
        .unwrap();
    let Some(DeviceServerMessage::Challenge {
        nonce, server_name, ..
    }) = ws_recv(&mut ws).await
    else {
        panic!("expected challenge")
    };
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let sig = host.sign(&device_challenge_message(&nonce, &server_name, ts));
    ws_send(
        &mut ws,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp: ts,
            signature: sig.to_vec(),
        },
    )
    .await;
    assert!(matches!(
        ws_recv(&mut ws).await,
        Some(DeviceServerMessage::AuthOk { .. })
    ));

    // Accepted: the caller gets back the hub ID and password the host answers with.
    let session_path = format!("/devices/{device_id}/sessions");
    let empty = json!({ "nonce": "accept" });
    let request = admin.post(&app, &session_path, &empty);
    let answer = async {
        ws_send(
            &mut ws,
            &DeviceClientMessage::Heartbeat {
                active_sessions: 0,
                stats: json!({}),
            },
        )
        .await;
        let Some(DeviceServerMessage::SessionRequest {
            session_id,
            requested_by,
        }) = ws_recv(&mut ws).await
        else {
            panic!("expected session_request")
        };
        assert_eq!(requested_by, "Admin");
        ws_send(
            &mut ws,
            &DeviceClientMessage::SessionAnswer {
                session_id,
                accept: true,
                hub_id: Some("123456789".into()),
                hub_password: Some("ABCDEFGHJKLM".into()),
            },
        )
        .await;
    };
    let (response, ()) = tokio::join!(request, answer);
    assert_eq!(response.status(), 200);
    let body = body_json(response).await;
    assert_eq!(body["accepted"], true);
    assert_eq!(body["hub_id"], "123456789");
    assert_eq!(body["hub_password"], "ABCDEFGHJKLM");

    // Declined: no hub details come back.
    let session_path = format!("/devices/{device_id}/sessions");
    let empty = json!({ "nonce": "decline" });
    let request = admin.post(&app, &session_path, &empty);
    let answer = async {
        ws_send(
            &mut ws,
            &DeviceClientMessage::Heartbeat {
                active_sessions: 0,
                stats: json!({}),
            },
        )
        .await;
        let Some(DeviceServerMessage::SessionRequest { session_id, .. }) = ws_recv(&mut ws).await
        else {
            panic!("expected session_request")
        };
        ws_send(
            &mut ws,
            &DeviceClientMessage::SessionAnswer {
                session_id,
                accept: false,
                hub_id: None,
                hub_password: None,
            },
        )
        .await;
    };
    let (response, ()) = tokio::join!(request, answer);
    assert_eq!(response.status(), 200);
    let body = body_json(response).await;
    assert_eq!(body["accepted"], false);
    assert!(body["hub_id"].is_null());
}

/// A connect code delegates the creator's access to whoever redeems it, is good for
/// one redemption only, and the redeemer then has ordinary access to the device.
#[tokio::test]
async fn connect_code_delegates_access_and_is_single_use() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let tok = body_json(
        admin
            .post(&app, "/devices/enrollment-tokens", &json!({}))
            .await,
    )
    .await;
    let host = Identity::generate();
    let enrolled = body_json(app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": host.public(), "hw_info": {}, "agent_version": "0.1.0" })).await).await;
    let device_id: uuid::Uuid = serde_json::from_value(enrolled["device_id"].clone()).unwrap();

    let (dev, _, _) = developer_session(&app, &admin, "dev@harbor.test").await;
    assert_eq!(
        dev.get(&app, &format!("/devices/{device_id}"))
            .await
            .status(),
        404,
        "no access before redeeming a code"
    );

    let r = admin
        .post(
            &app,
            &format!("/devices/{device_id}/connect-codes"),
            &json!({}),
        )
        .await;
    assert_eq!(r.status(), 201);
    let body = body_json(r).await;
    let code = body["code"].as_str().unwrap().to_string();
    assert!(!body["expires_at"].as_str().unwrap().is_empty());

    let r = dev
        .post(&app, "/connect-codes/redeem", &json!({ "code": code }))
        .await;
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["device_id"], device_id.to_string());

    assert_eq!(
        dev.get(&app, &format!("/devices/{device_id}"))
            .await
            .status(),
        200,
        "redeeming the code granted access"
    );

    // A distinct body (an extra ignored field): otherwise this would be byte-identical
    // to the first redeem call within the same second, and the client-signature replay
    // guard would reject it as a literal replay before it ever reached the handler.
    let r = dev
        .post(
            &app,
            "/connect-codes/redeem",
            &json!({ "code": code, "nonce": "retry" }),
        )
        .await;
    assert_eq!(r.status(), 404);
    assert_eq!(error_code(r).await, "connect_code_invalid");
}

#[tokio::test]
async fn device_goes_offline_when_heartbeats_stop() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let tok = body_json(
        admin
            .post(&app, "/devices/enrollment-tokens", &json!({}))
            .await,
    )
    .await;
    let host = Identity::generate();
    let enrolled = body_json(app.post_json("/devices/enroll", &json!({ "token": tok["token"], "keys": host.public(), "hw_info": {}, "agent_version": "0.1.0" })).await).await;
    let device_id: uuid::Uuid = serde_json::from_value(enrolled["device_id"].clone()).unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(app.ws_url("/ws/device"))
        .await
        .unwrap();
    let Some(DeviceServerMessage::Challenge {
        nonce, server_name, ..
    }) = ws_recv(&mut ws).await
    else {
        panic!()
    };
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    ws_send(
        &mut ws,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp: ts,
            signature: host
                .sign(&device_challenge_message(&nonce, &server_name, ts))
                .to_vec(),
        },
    )
    .await;
    assert!(matches!(
        ws_recv(&mut ws).await,
        Some(DeviceServerMessage::AuthOk { .. })
    ));
    assert_eq!(
        body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await["online"],
        true
    );
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    assert_eq!(
        body_json(admin.get(&app, &format!("/devices/{device_id}")).await).await["online"],
        false
    );
    assert!(
        ws_recv(&mut ws).await.is_none(),
        "server closes idle connections"
    );
}

#[tokio::test]
async fn refresh_rotates_and_reuse_revokes_the_family() {
    let app = TestApp::spawn().await;
    let (mut admin, _, _) = app.admin_session().await;
    let first_refresh = admin.refresh.clone();

    let r = admin.refresh(&app).await;
    assert_eq!(r.status(), 200);
    let t: TokenResponse = r.json().await.unwrap();
    assert_ne!(t.refresh_token, first_refresh);
    admin.adopt(&t);
    assert_eq!(admin.get(&app, "/me").await.status(), 200);

    // Present the old (rotated) token again: theft signal → family revoked.
    let second_refresh = admin.refresh.clone();
    admin.refresh = first_refresh;
    let r = admin.refresh(&app).await;
    assert_eq!(r.status(), 401);
    assert_eq!(error_code(r).await, "refresh_reused");
    admin.refresh = second_refresh;
    let r = admin.refresh(&app).await;
    assert_eq!(
        error_code(r).await,
        "refresh_reused",
        "the whole family is dead"
    );
    let events = body_json(
        admin
            .get(&app, "/security-events?min_severity=critical")
            .await,
    )
    .await;
    assert!(events["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "refresh.reuse_detected"));

    // Access token still valid until expiry; disabling the account kills it immediately.
    assert_eq!(admin.get(&app, "/me").await.status(), 200);
}

#[tokio::test]
async fn disabled_user_and_revoked_client_device_lose_access_immediately() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let (dev, _, _) = developer_session(&app, &admin, "dev@harbor.test").await;
    assert_eq!(dev.get(&app, "/me").await.status(), 200);

    // Revoke the developer's laptop.
    let r = admin
        .delete(
            &app,
            &format!(
                "/users/{}/client-devices/{}",
                dev.user_id, dev.client_device_id
            ),
        )
        .await;
    assert_eq!(r.status(), 204);
    let r = dev.get(&app, "/me").await;
    assert_eq!(error_code(r).await, "client_device_revoked");

    // Disable the account.
    let (dev2, _, _) = developer_session(&app, &admin, "dev2@harbor.test").await;
    assert_eq!(
        admin
            .patch(
                &app,
                &format!("/users/{}", dev2.user_id),
                &json!({ "status": "disabled" })
            )
            .await
            .status(),
        200
    );
    assert_eq!(
        error_code(dev2.get(&app, "/me").await).await,
        "account_disabled"
    );
    let r = app
        .post_json(
            "/auth/login",
            &json!({ "email": "dev2@harbor.test", "password": PASSWORD }),
        )
        .await;
    assert_eq!(error_code(r).await, "invalid_credentials");

    // Admin safety rails.
    let r = admin
        .patch(
            &app,
            &format!("/users/{}", admin.user_id),
            &json!({ "role": "developer" }),
        )
        .await;
    assert_eq!(error_code(r).await, "self_demotion");
}

#[tokio::test]
async fn login_lockout_and_rate_limits() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    // Accept the invite but never log in, so no earlier attempt counts toward the per-email limit.
    let (_, invite) = invite_user(&app, &admin, "dev@harbor.test", "developer").await;
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);

    // 10 bad passwords lock the account (the per-email rate limit is also 10/min).
    let mut last = None;
    for _ in 0..10 {
        let r = app
            .post_json(
                "/auth/login",
                &json!({ "email": "dev@harbor.test", "password": "wrong-wrong-wrong" }),
            )
            .await;
        last = Some(r.status().as_u16());
    }
    assert_eq!(last, Some(401));
    // The 11th attempt hits the per-email rate limit.
    let r = app
        .post_json(
            "/auth/login",
            &json!({ "email": "dev@harbor.test", "password": PASSWORD }),
        )
        .await;
    assert_eq!(r.status(), 429);
    // Check the lock directly in the database.
    let locked: Option<time::OffsetDateTime> = sqlx::query_scalar("SELECT locked_until FROM user_credentials c JOIN users u ON u.id = c.user_id WHERE u.email = 'dev@harbor.test'")
        .fetch_one(&app.db).await.unwrap();
    assert!(
        locked.is_some_and(|t| t > time::OffsetDateTime::now_utc()),
        "account should be locked"
    );

    // Per-IP limit: 20 attempts per minute across any emails.
    let mut saw_429 = false;
    for i in 0..25 {
        let r = app
            .post_json(
                "/auth/login",
                &json!({ "email": format!("nobody{i}@harbor.test"), "password": "x" }),
            )
            .await;
        if r.status() == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "per-IP login rate limit must trigger");

    let events = body_json(admin.get(&app, "/security-events").await).await;
    let kinds: Vec<&str> = events["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"login.failed"));
    assert!(kinds.contains(&"rate.limited"));
}

#[tokio::test]
async fn audit_is_paginated_and_filtered() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    for i in 0..3 {
        assert_eq!(
            admin
                .post(&app, "/groups", &json!({ "name": format!("g{i}") }))
                .await
                .status(),
            201
        );
    }
    let page1 = body_json(admin.get(&app, "/audit?limit=2").await).await;
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().expect("more pages");
    let page2 = body_json(
        admin
            .get(&app, &format!("/audit?limit=2&cursor={cursor}"))
            .await,
    )
    .await;
    assert!(!page2["items"].as_array().unwrap().is_empty());
    let first_ids: Vec<&Value> = page1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["id"])
        .collect();
    assert!(!first_ids.contains(&&page2["items"][0]["id"]));
    assert_eq!(admin.get(&app, "/audit?limit=0").await.status(), 400);
    assert_eq!(admin.get(&app, "/audit?cursor=nope").await.status(), 400);

    // Filtering by action prefix.
    let groups_only = body_json(admin.get(&app, "/audit?action=group.").await).await;
    assert!(groups_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["action"].as_str().unwrap().starts_with("group.")));
}

#[tokio::test]
async fn health_and_openapi_are_served() {
    let app = TestApp::spawn().await;
    let r = app
        .http
        .get(format!("{}/healthz", app.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = app.http.get(app.url("/openapi.json")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let doc: Value = r.json().await.unwrap();
    assert!(
        doc["paths"]["/v1/auth/login"].is_object() || doc["paths"]["/auth/login"].is_object(),
        "login path documented: {}",
        doc["paths"]
    );
    assert!(doc["components"]["securitySchemes"]["bearer"].is_object());
    let r = app.http.get(app.url("/nope")).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn parallel_code_guessing_is_capped() {
    let app = TestApp::spawn().await;
    let (_admin, _, _) = app.admin_session().await;
    let login = body_json(
        app.post_json(
            "/auth/login",
            &json!({ "email": ADMIN_EMAIL, "password": PASSWORD }),
        )
        .await,
    )
    .await;
    assert_eq!(login["next"], "totp");
    let body = json!({ "login_token": login["login_token"], "code": "abcdef" });
    let responses =
        futures::future::join_all((0..25).map(|_| app.post_json("/auth/totp/verify", &body))).await;
    let mut evaluated = 0;
    for r in responses {
        if error_code(r).await == "invalid_code" {
            evaluated += 1;
        }
    }
    assert_eq!(evaluated, 5, "exactly the per-token limit is evaluated");
}

#[tokio::test]
async fn a_completed_login_can_be_redeemed_only_once() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;
    let (_, invite) = invite_user(&app, &admin, "aud@harbor.test", "auditor").await;
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);

    // Drive the login up to the final step by hand.
    let login = body_json(
        app.post_json(
            "/auth/login",
            &json!({ "email": "aud@harbor.test", "password": PASSWORD }),
        )
        .await,
    )
    .await;
    let token = login["login_token"].as_str().unwrap().to_owned();
    let setup = body_json(
        app.post_json("/auth/totp/setup", &json!({ "login_token": token }))
            .await,
    )
    .await;
    let secret = totp_rs::Secret::Encoded(setup["secret_base32"].as_str().unwrap().into())
        .to_bytes()
        .unwrap();
    let r = app
        .post_json(
            "/auth/totp/confirm",
            &json!({ "login_token": token, "code": totp_code(&secret) }),
        )
        .await;
    assert_eq!(r.status(), 200);

    let id = Identity::generate();
    let body = json!({ "login_token": token, "client_device": {
        "name": "pc", "os_info": {}, "keys": id.public(),
        "signature": data_encoding::BASE64URL_NOPAD.encode(&id.sign(token.as_bytes())) } });
    let responses =
        futures::future::join_all((0..6).map(|_| app.post_json("/auth/complete", &body))).await;
    let ok = responses.iter().filter(|r| r.status() == 200).count();
    assert_eq!(ok, 1, "exactly one completion may succeed");
}

#[tokio::test]
async fn create_and_update_responses_reflect_the_new_values() {
    let app = TestApp::spawn().await;
    let (admin, _, _) = app.admin_session().await;

    let g = body_json(
        admin
            .post(&app, "/groups", &json!({ "name": "before" }))
            .await,
    )
    .await;
    assert_eq!(g["name"], "before");
    let path = format!("/groups/{}", g["id"].as_str().unwrap());
    let g = body_json(admin.patch(&app, &path, &json!({ "name": "after" })).await).await;
    assert_eq!(g["name"], "after");

    let (user_id, _) = invite_user(&app, &admin, "u@harbor.test", "developer").await;
    let u = body_json(
        admin
            .patch(
                &app,
                &format!("/users/{user_id}"),
                &json!({ "display_name": "Renamed", "role": "auditor" }),
            )
            .await,
    )
    .await;
    assert_eq!(u["display_name"], "Renamed");
    assert_eq!(u["role"], "auditor");

    let tok = body_json(
        admin
            .post(&app, "/devices/enrollment-tokens", &json!({}))
            .await,
    )
    .await;
    let enrolled = body_json(
        app.post_json(
            "/devices/enroll",
            &json!({ "token": tok["token"], "keys": Identity::generate().public(), "hw_info": {}, "agent_version": "0.1.0" }),
        )
        .await,
    )
    .await;
    let path = format!("/devices/{}", enrolled["device_id"].as_str().unwrap());
    let d = body_json(
        admin
            .patch(&app, &path, &json!({ "name": "renamed-box" }))
            .await,
    )
    .await;
    assert_eq!(d["name"], "renamed-box");
    let mut policy = d["policy"].clone();
    policy["consent"] = json!("ask_required");
    let d = body_json(admin.patch(&app, &path, &json!({ "policy": policy })).await).await;
    assert_eq!(d["policy"]["consent"], "ask_required");
}
