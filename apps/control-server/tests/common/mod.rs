//! Shared harness for control-server integration tests: an in-process server
//! on an ephemeral port backed by a fresh PostgreSQL database, plus a client
//! that performs the full login flow and signs mutating requests the way the
//! real developer client does.

#![allow(dead_code)]

use std::time::Duration;

use harbor_control::{bind, migrate, serve, Config};
use harbor_crypto::Identity;
use harbor_proto::api::{
    client_signature_message, format_client_signature, ClientDeviceRegistration,
    LoginCompleteRequest, LoginRequest, LoginResponse, LoginStep, TokenResponse,
    TotpConfirmRequest, TotpSetupRequest, TotpSetupResponse, TotpVerifyRequest,
    CLIENT_SIGNATURE_HEADER,
};
use harbor_testkit::{RoleDb, TestDb};
use reqwest::{Method, Response};
use serde_json::Value;
use sqlx::PgPool;
use tempfile::TempDir;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

pub const ADMIN_EMAIL: &str = "admin@harbor.test";
pub const PASSWORD: &str = "correct horse battery staple";

pub struct TestApp {
    pub base: String,
    /// Connected as the restricted application role, exactly like the server.
    pub db: PgPool,
    pub http: reqwest::Client,
    _keys: TempDir,
    _db: RoleDb,
}

impl TestApp {
    pub async fn spawn() -> TestApp {
        let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
        let testdb = TestDb::with_roles().await.expect("test database");
        migrate(&testdb.owner_url, &testdb.app_role)
            .await
            .expect("migrate");
        let keys = tempfile::tempdir().expect("tempdir");
        let config = Config::for_tests(testdb.app_url.clone(), keys.path().to_path_buf());
        let pool = harbor_control::connect(&testdb.app_url, 5)
            .await
            .expect("pool");
        let bound = bind(config, pool.clone()).await.expect("bind");
        let base = format!("http://{}", bound.addr);
        tokio::spawn(async move {
            serve(bound, std::future::pending()).await.expect("serve");
        });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        TestApp {
            base,
            db: pool,
            http,
            _keys: keys,
            _db: testdb,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}/v1{path}", self.base)
    }

    pub fn ws_url(&self, path: &str) -> String {
        format!("{}/v1{path}", self.base.replacen("http://", "ws://", 1))
    }

    /// Unauthenticated JSON POST.
    pub async fn post_json(&self, path: &str, body: &Value) -> Response {
        self.http
            .post(self.url(path))
            .json(body)
            .send()
            .await
            .expect("request")
    }

    /// Create the first admin and return their invite token.
    pub async fn bootstrap_admin(&self) -> String {
        let (_, token) =
            harbor_control::bootstrap::create_first_admin(&self.db, ADMIN_EMAIL, "Admin")
                .await
                .expect("bootstrap admin");
        token
    }

    pub async fn accept_invite(&self, token: &str, password: &str) -> Response {
        self.post_json(
            "/auth/accept-invite",
            &serde_json::json!({ "invite_token": token, "password": password }),
        )
        .await
    }

    /// Full login as a brand-new or returning client machine. `totp_secret` is filled on first enrolment and reused later.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        totp_secret: &mut Option<Vec<u8>>,
        identity: &Identity,
    ) -> Session {
        let resp = self
            .post_json(
                "/auth/login",
                &serde_json::to_value(LoginRequest {
                    email: email.into(),
                    password: password.into(),
                })
                .unwrap(),
            )
            .await;
        assert_eq!(
            resp.status(),
            200,
            "login: {}",
            resp.text().await.unwrap_or_default()
        );
        let mut step: LoginResponse = resp.json().await.unwrap();
        loop {
            match step.next {
                LoginStep::TotpSetup => {
                    let r = self
                        .post_json(
                            "/auth/totp/setup",
                            &serde_json::to_value(TotpSetupRequest {
                                login_token: step.login_token.clone(),
                            })
                            .unwrap(),
                        )
                        .await;
                    assert_eq!(r.status(), 200);
                    let setup: TotpSetupResponse = r.json().await.unwrap();
                    let secret = Secret::Encoded(setup.secret_base32).to_bytes().unwrap();
                    let code = totp_code(&secret);
                    *totp_secret = Some(secret);
                    let r = self
                        .post_json(
                            "/auth/totp/confirm",
                            &serde_json::to_value(TotpConfirmRequest {
                                login_token: step.login_token.clone(),
                                code,
                            })
                            .unwrap(),
                        )
                        .await;
                    assert_eq!(
                        r.status(),
                        200,
                        "totp confirm: {}",
                        r.text().await.unwrap_or_default()
                    );
                    step = r.json().await.unwrap();
                }
                LoginStep::Totp => {
                    let code = totp_code(totp_secret.as_ref().expect("known totp secret"));
                    let r = self
                        .post_json(
                            "/auth/totp/verify",
                            &serde_json::to_value(TotpVerifyRequest {
                                login_token: step.login_token.clone(),
                                code,
                            })
                            .unwrap(),
                        )
                        .await;
                    assert_eq!(
                        r.status(),
                        200,
                        "totp verify: {}",
                        r.text().await.unwrap_or_default()
                    );
                    step = r.json().await.unwrap();
                }
                LoginStep::Complete => break,
            }
        }
        let sig = identity.sign(step.login_token.as_bytes());
        let req = LoginCompleteRequest {
            login_token: step.login_token,
            client_device: ClientDeviceRegistration {
                name: "test-laptop".into(),
                os_info: serde_json::json!({ "os": "Windows 11" }),
                keys: identity.public(),
                signature: data_encoding::BASE64URL_NOPAD.encode(&sig),
            },
        };
        let r = self
            .post_json("/auth/complete", &serde_json::to_value(req).unwrap())
            .await;
        assert_eq!(
            r.status(),
            200,
            "complete: {}",
            r.text().await.unwrap_or_default()
        );
        let tokens: TokenResponse = r.json().await.unwrap();
        Session {
            identity: identity.public_clone(),
            access: tokens.access_token,
            refresh: tokens.refresh_token,
            client_device_id: tokens.client_device_id,
            user_id: tokens.user.id,
        }
    }

    /// Bootstrap, accept, log in as admin.
    pub async fn admin_session(&self) -> (Session, Identity, Option<Vec<u8>>) {
        let invite = self.bootstrap_admin().await;
        assert_eq!(self.accept_invite(&invite, PASSWORD).await.status(), 200);
        let id = Identity::generate();
        let mut secret = None;
        let s = self.login(ADMIN_EMAIL, PASSWORD, &mut secret, &id).await;
        (s, id, secret)
    }
}

pub fn totp_code(secret: &[u8]) -> String {
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret.to_vec(),
        None,
        String::new(),
    )
    .unwrap()
    .generate_current()
    .unwrap()
}

/// A logged-in client machine.
pub struct Session {
    identity: IdentityHandle,
    pub access: String,
    pub refresh: String,
    pub client_device_id: Uuid,
    pub user_id: Uuid,
}

/// `Identity` is not `Clone`; tests keep the original and the session keeps a re-derived copy.
pub struct IdentityHandle(Identity);

trait PublicClone {
    fn public_clone(&self) -> IdentityHandle;
}
impl PublicClone for Identity {
    fn public_clone(&self) -> IdentityHandle {
        IdentityHandle(Identity::from_secret_bytes(&*self.to_secret_bytes()).unwrap())
    }
}

impl Session {
    pub fn sign_header(&self, method: &Method, path_and_query: &str, body: &[u8]) -> String {
        let ts = time::OffsetDateTime::now_utc().unix_timestamp();
        let body_hash = data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(body));
        let msg = client_signature_message(method.as_str(), path_and_query, ts, &body_hash);
        format_client_signature(ts, &self.identity.0.sign(&msg))
    }

    /// Authenticated request; mutations are signed with the client device key.
    pub async fn request(
        &self,
        app: &TestApp,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Response {
        let bytes = body
            .map(|b| serde_json::to_vec(b).unwrap())
            .unwrap_or_default();
        let mut req = app
            .http
            .request(method.clone(), app.url(path))
            .bearer_auth(&self.access);
        if method != Method::GET {
            req = req.header(
                CLIENT_SIGNATURE_HEADER,
                self.sign_header(&method, &format!("/v1{path}"), &bytes),
            );
        }
        if body.is_some() {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }
        req.send().await.expect("request")
    }

    pub async fn get(&self, app: &TestApp, path: &str) -> Response {
        self.request(app, Method::GET, path, None).await
    }
    pub async fn post(&self, app: &TestApp, path: &str, body: &Value) -> Response {
        self.request(app, Method::POST, path, Some(body)).await
    }
    pub async fn patch(&self, app: &TestApp, path: &str, body: &Value) -> Response {
        self.request(app, Method::PATCH, path, Some(body)).await
    }
    pub async fn delete(&self, app: &TestApp, path: &str) -> Response {
        self.request(app, Method::DELETE, path, None).await
    }

    /// Refresh via the real endpoint (signed), replacing stored tokens.
    pub async fn refresh(&mut self, app: &TestApp) -> Response {
        let body =
            serde_json::to_vec(&serde_json::json!({ "refresh_token": self.refresh })).unwrap();
        let resp = app
            .http
            .post(app.url("/auth/refresh"))
            .header(
                CLIENT_SIGNATURE_HEADER,
                self.sign_header(&Method::POST, "/v1/auth/refresh", &body),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .expect("refresh");
        resp
    }

    pub fn adopt(&mut self, tokens: &TokenResponse) {
        self.access = tokens.access_token.clone();
        self.refresh = tokens.refresh_token.clone();
    }
}

/// Invite a user as admin and return (user id, invite token).
pub async fn invite_user(
    app: &TestApp,
    admin: &Session,
    email: &str,
    role: &str,
) -> (Uuid, String) {
    let r = admin
        .post(
            app,
            "/users",
            &serde_json::json!({ "email": email, "display_name": email, "role": role }),
        )
        .await;
    assert_eq!(
        r.status(),
        201,
        "invite: {}",
        r.text().await.unwrap_or_default()
    );
    let v: Value = r.json().await.unwrap();
    (
        Uuid::parse_str(v["user"]["id"].as_str().unwrap()).unwrap(),
        v["invite_token"].as_str().unwrap().to_owned(),
    )
}

/// Invite, accept and log in a developer.
pub async fn developer_session(
    app: &TestApp,
    admin: &Session,
    email: &str,
) -> (Session, Identity, Option<Vec<u8>>) {
    let (_, invite) = invite_user(app, admin, email, "developer").await;
    assert_eq!(app.accept_invite(&invite, PASSWORD).await.status(), 200);
    let id = Identity::generate();
    let mut secret = None;
    let s = app.login(email, PASSWORD, &mut secret, &id).await;
    (s, id, secret)
}

pub async fn body_json(r: Response) -> Value {
    r.json().await.expect("json body")
}

pub async fn error_code(r: Response) -> String {
    let v: Value = r.json().await.expect("error json");
    v["error"]["code"].as_str().unwrap_or("").to_owned()
}
