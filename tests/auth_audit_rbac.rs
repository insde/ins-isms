use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use chrono_tz::Europe::Berlin;
use ins_isms::{
    audit::verify_hash_chain,
    auth::{
        password::hash_password,
        rbac::{Role, forbid_auditor},
        session::create_session,
    },
    build_router,
    config::{AppEnv, Config, StorageBackendConfig},
    db::begin_audited_tx,
    seed::seed_initial_data,
    state::AppState,
    storage::LocalBlobStorage,
};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

fn test_config() -> Arc<Config> {
    Arc::new(Config {
        app_env: AppEnv::Development,
        bind_addr: "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        app_base_url: Url::parse("http://localhost:8080").unwrap(),
        app_timezone: Berlin,
        app_brand_name: "ins-isms".to_string(),
        app_brand_logo_path: None,
        app_doc_link_format: ins_isms::config::DEFAULT_DOC_LINK_FORMAT.to_string(),
        database_url: "postgres://unused".to_string(),
        migration_database_url: "postgres://unused".to_string(),
        session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
        session_ttl_hours: 12,
        cookie_secure: false,
        trust_proxy: false,
        init_admin_email: Some("init-admin@example.com".to_string()),
        init_admin_password: Some("InitialAdminPass123!".to_string()),
        oidc: None,
        storage: StorageBackendConfig::Local {
            path: PathBuf::from("./target/test-blobs"),
        },
        max_upload_bytes: 1024 * 1024,
        typst_bin_path: PathBuf::from("typst"),
        typst_font_paths: None,
        pdf_template_dir: None,
        seed_starter_content: true,
        seed_dir: PathBuf::from("./seeds"),
        smtp: None,
        rust_log: "warn".to_string(),
    })
}

fn test_state(pool: PgPool, config: Arc<Config>) -> AppState {
    AppState {
        pool,
        config,
        storage: Arc::new(LocalBlobStorage::new(PathBuf::from("./target/test-blobs"))),
        brand_logo: None,
    }
}

fn extract_set_cookie_pair(resp: &axum::response::Response) -> Option<String> {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(pair) = s.split(';').next()
            && pair.starts_with("ins_session=")
        {
            return Some(pair.to_string());
        }
    }
    None
}

async fn insert_user(
    pool: &PgPool,
    email: &str,
    password: &str,
    role: Role,
    expires_at: Option<chrono::DateTime<Utc>>,
) -> Uuid {
    let hash = hash_password(password).await.unwrap();
    sqlx::query_scalar(
        r#"
        INSERT INTO users (email, full_name, password_hash, role, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id
        "#,
    )
    .bind(email)
    .bind("Test User")
    .bind(hash)
    .bind(role.as_str())
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn zero_touch_admin_seeding_is_repeatablet(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    seed_initial_data(&pool, &cfg).await.unwrap();

    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(admin_count, 1);

    let profile_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organization_profile")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(profile_count, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn brute_force_lockout_returns_429_after_five_failures(pool: PgPool) {
    let cfg = test_config();
    insert_user(
        &pool,
        "opfer@example.com",
        "RichtigesPasswort12!",
        Role::Employee,
        None,
    )
    .await;
    let app = build_router(test_state(pool.clone(), cfg));

    for _ in 0..5 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(
                "email=opfer%40example.com&password=Falsch123456!",
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let req6 = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "email=opfer%40example.com&password=RichtigesPasswort12!",
        ))
        .unwrap();
    let resp6 = app.oneshot(req6).await.unwrap();
    assert_eq!(resp6.status(), StatusCode::TOO_MANY_REQUESTS);

    let locked_events: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.login_locked'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(locked_events, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn csrf_middleware_blocks_missing_or_invalid_origin_and_token(pool: PgPool) {
    let cfg = test_config();
    let uid = insert_user(
        &pool,
        "user@example.com",
        "MeinPasswort123!",
        Role::Employee,
        None,
    )
    .await;
    let app = build_router(test_state(pool.clone(), cfg));

    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "email=user%40example.com&password=MeinPasswort123!",
        ))
        .unwrap();
    let login_resp = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let cookie_pair = extract_set_cookie_pair(&login_resp).unwrap();

    assert_eq!(
        login_resp.headers().get("x-frame-options").unwrap(),
        &HeaderValue::from_static("DENY")
    );
    assert_eq!(
        login_resp.headers().get("x-content-type-options").unwrap(),
        &HeaderValue::from_static("nosniff")
    );

    let no_origin = Request::builder()
        .method(Method::POST)
        .uri("/logout")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let bad_origin = Request::builder()
        .method(Method::POST)
        .uri("/logout")
        .header(header::COOKIE, &cookie_pair)
        .header(header::ORIGIN, "https://evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/logout")
        .header(header::COOKIE, &cookie_pair)
        .header(header::ORIGIN, "http://localhost:8080")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_csrf).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let csrf_token: String =
        sqlx::query_scalar("SELECT csrf_token FROM sessions WHERE user_id = $1")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap();
    let valid_logout = Request::builder()
        .method(Method::POST)
        .uri("/logout")
        .header(header::COOKIE, &cookie_pair)
        .header(header::ORIGIN, "http://localhost:8080")
        .header("x-csrf-token", csrf_token)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(valid_logout).await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn expired_user_loses_session_access_immediately_and_htmx_gets_hx_redirect(pool: PgPool) {
    let cfg = test_config();
    let uid = insert_user(
        &pool,
        "auditor@example.com",
        "AuditorPass123!",
        Role::Auditor,
        Some(Utc::now() + Duration::hours(2)),
    )
    .await;
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "email=auditor%40example.com&password=AuditorPass123!",
        ))
        .unwrap();
    let login_resp = app.clone().oneshot(login_req).await.unwrap();
    let cookie_pair = extract_set_cookie_pair(&login_resp).unwrap();

    let ok_req = Request::builder()
        .method(Method::GET)
        .uri("/audit-logs/verify")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty())
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    sqlx::query("UPDATE users SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(uid)
        .execute(&pool)
        .await
        .unwrap();

    let expired_req = Request::builder()
        .method(Method::GET)
        .uri("/audit-logs")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty())
        .unwrap();
    let expired_resp = app.clone().oneshot(expired_req).await.unwrap();
    assert_eq!(expired_resp.status(), StatusCode::SEE_OTHER);

    let htmx_req = Request::builder()
        .method(Method::GET)
        .uri("/audit-logs")
        .header(header::COOKIE, &cookie_pair)
        .header("hx-request", "true")
        .body(Body::empty())
        .unwrap();
    let htmx_resp = app.oneshot(htmx_req).await.unwrap();
    assert_eq!(htmx_resp.status(), StatusCode::OK);
    assert_eq!(
        htmx_resp.headers().get("hx-redirect").unwrap(),
        &HeaderValue::from_static("/login")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn auditor_is_strictly_read_only_on_admin_endpoints(pool: PgPool) {
    let cfg = test_config();
    let auditor_id = insert_user(
        &pool,
        "pruefer@example.com",
        "PrueferPass123!",
        Role::Auditor,
        None,
    )
    .await;
    let target_id = insert_user(
        &pool,
        "mitarbeiter@example.com",
        "Mitarbeiter123!",
        Role::Employee,
        None,
    )
    .await;

    let (sid, csrf) = create_session(&pool, auditor_id, None, None, 12)
        .await
        .unwrap();
    let signed = ins_isms::auth::session::sign_session_id(&sid, &cfg.session_secret).unwrap();
    let cookie_pair = format!("ins_session={signed}");

    let app = build_router(test_state(pool, cfg));
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/settings/users/{target_id}/reset-password"))
        .header(header::COOKIE, cookie_pair)
        .header(header::ORIGIN, "http://localhost:8080")
        .header("x-csrf-token", csrf)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(""))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let dummy_auditor = ins_isms::auth::rbac::CurrentUser {
        id: auditor_id,
        email: "pruefer@example.com".to_string(),
        full_name: "Prüfer".to_string(),
        role: Role::Auditor,
        organization_unit_id: None,
        session_id: "s".to_string(),
        csrf_token: "c".to_string(),
    };
    assert!(forbid_auditor(&dummy_auditor).is_err());
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_hash_chain_is_immutable_and_detects_tampering(pool: PgPool) {
    let cfg = test_config();
    let admin_id = insert_user(
        &pool,
        "admin@example.com",
        "AdminPasswort123!",
        Role::Admin,
        None,
    )
    .await;

    let mut tx = begin_audited_tx(&pool, Some(admin_id), Some("10.0.0.5".parse().unwrap()))
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO system_assets (asset_code, name, asset_type, owner_user_id)
        VALUES ('SYS-001', 'ERP-System', 'application', $1)
        "#,
    )
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let valid_res = verify_hash_chain(&pool).await.unwrap();
    assert!(valid_res.is_valid());
    assert!(valid_res.total_entries >= 2);

    let update_err = sqlx::query("UPDATE audit_logs SET summary = 'manipuliert' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(update_err.to_string().contains("immutable"));

    let delete_err = sqlx::query("DELETE FROM audit_logs WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(delete_err.to_string().contains("immutable"));

    sqlx::query("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_logs SET summary = 'heimlich geaendert' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable")
        .execute(&pool)
        .await
        .unwrap();

    let compromised = verify_hash_chain(&pool).await.unwrap();
    assert!(!compromised.is_valid());
    assert_eq!(compromised.first_broken_id, Some(1));

    let (sid, _) = create_session(&pool, admin_id, None, None, 12)
        .await
        .unwrap();
    let signed = ins_isms::auth::session::sign_session_id(&sid, &cfg.session_secret).unwrap();
    let app = build_router(test_state(pool, cfg));

    let verify_req = Request::builder()
        .method(Method::GET)
        .uri("/audit-logs/verify")
        .header(header::COOKIE, format!("ins_session={signed}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(verify_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 64)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("COMPROMISED"));
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_log_list_shows_actor_and_detail_drawer_renders_diff(pool: PgPool) {
    let cfg = test_config();
    let actor_id = insert_user(
        &pool,
        "audit-actor@example.com",
        "ActorPasswort123!",
        Role::Iso,
        None,
    )
    .await;
    let auditor_id = insert_user(
        &pool,
        "audit-viewer@example.com",
        "AuditorPasswort123!",
        Role::Auditor,
        None,
    )
    .await;
    let employee_id = insert_user(
        &pool,
        "audit-employee@example.com",
        "EmployeePass123!",
        Role::Employee,
        None,
    )
    .await;
    let owner_id = insert_user(
        &pool,
        "audit-owner@example.com",
        "OwnerPasswort123!",
        Role::Owner,
        None,
    )
    .await;

    let mut tx = begin_audited_tx(&pool, Some(actor_id), Some("10.10.0.1".parse().unwrap()))
        .await
        .unwrap();
    let asset_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO system_assets (asset_code, name, asset_type, owner_user_id)
        VALUES ('SYS-DIFF-1', 'Alt-System', 'application', $1)
        RETURNING id
        "#,
    )
    .bind(actor_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx2 = begin_audited_tx(&pool, Some(actor_id), Some("10.10.0.1".parse().unwrap()))
        .await
        .unwrap();
    sqlx::query("UPDATE system_assets SET name = 'Neu-System' WHERE id = $1")
        .bind(asset_id)
        .execute(&mut *tx2)
        .await
        .unwrap();
    tx2.commit().await.unwrap();

    let update_log_id: i64 = sqlx::query_scalar(
        "SELECT id FROM audit_logs WHERE entity_type = 'system_assets' AND action = 'system_assets.updated' AND entity_id = $1",
    )
    .bind(asset_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();

    let (auditor_sid, _) = create_session(&pool, auditor_id, None, None, 12)
        .await
        .unwrap();
    let auditor_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&auditor_sid, &cfg.session_secret).unwrap()
    );
    let (emp_sid, _) = create_session(&pool, employee_id, None, None, 12)
        .await
        .unwrap();
    let emp_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&emp_sid, &cfg.session_secret).unwrap()
    );
    let (owner_sid, _) = create_session(&pool, owner_id, None, None, 12)
        .await
        .unwrap();
    let owner_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&owner_sid, &cfg.session_secret).unwrap()
    );

    let app = build_router(test_state(pool, cfg));

    let list_req = Request::builder()
        .method(Method::GET)
        .uri("/audit-logs")
        .header(header::COOKIE, &auditor_cookie)
        .body(Body::empty())
        .unwrap();
    let list_resp = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = String::from_utf8(
        to_bytes(list_resp.into_body(), 1024 * 128)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(list_body.contains("Test User (audit-actor@example.com)"));
    assert!(list_body.contains(&format!("/audit-logs/{update_log_id}")));

    let drawer_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/audit-logs/{update_log_id}"))
        .header(header::COOKIE, &auditor_cookie)
        .body(Body::empty())
        .unwrap();
    let drawer_resp = app.clone().oneshot(drawer_req).await.unwrap();
    assert_eq!(drawer_resp.status(), StatusCode::OK);
    let drawer_body = String::from_utf8(
        to_bytes(drawer_resp.into_body(), 1024 * 64)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(drawer_body.contains("Test User (audit-actor@example.com)"));
    assert!(drawer_body.contains("Alt-System"));
    assert!(drawer_body.contains("Neu-System"));

    for forbidden_cookie in [&emp_cookie, &owner_cookie] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/audit-logs/{update_log_id}"))
            .header(header::COOKIE, forbidden_cookie.as_str())
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_log_drawer_renders_colored_side_by_side_diff_for_multiline_markdown(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();

    let actor_id = insert_user(
        &pool,
        "audit-md-actor@example.com",
        "ActorPasswort123!",
        Role::Iso,
        None,
    )
    .await;
    let auditor_id = insert_user(
        &pool,
        "audit-md-auditor@example.com",
        "AuditorPasswort123!",
        Role::Auditor,
        None,
    )
    .await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels ORDER BY rank ASC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    let mut tx = begin_audited_tx(&pool, Some(actor_id), Some("10.10.0.2".parse().unwrap()))
        .await
        .unwrap();
    let doc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO documents (doc_code, title, doc_type, source_type, classification_level_id, owner_user_id)
        VALUES ('POL-AUD-1', 'Audit-Diff-Test', 'policy', 'markdown_editor', $1, $2)
        RETURNING id
        "#,
    )
    .bind(level_id)
    .bind(actor_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let ver_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, author_id)
        VALUES ($1, '0.1', 'draft', E'# Überschrift\nAltzeile für example.com\n<script>alert(1)</script>\n', $2)
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(actor_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx2 = begin_audited_tx(&pool, Some(actor_id), Some("10.10.0.2".parse().unwrap()))
        .await
        .unwrap();
    sqlx::query("UPDATE document_versions SET content_markdown = $1 WHERE id = $2")
        .bind("# Überschrift\nNeuzeile für example.com\nErgänzte Vorgabe\n")
        .bind(ver_id)
        .execute(&mut *tx2)
        .await
        .unwrap();
    tx2.commit().await.unwrap();

    let update_log_id: i64 = sqlx::query_scalar(
        "SELECT id FROM audit_logs WHERE entity_type = 'document_versions' AND action = 'document_versions.updated' AND entity_id = $1",
    )
    .bind(ver_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();

    let (auditor_sid, _) = create_session(&pool, auditor_id, None, None, 12)
        .await
        .unwrap();
    let auditor_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&auditor_sid, &cfg.session_secret).unwrap()
    );

    let app = build_router(test_state(pool, cfg));
    let drawer_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/audit-logs/{update_log_id}"))
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drawer_resp.status(), StatusCode::OK);
    let drawer_html = String::from_utf8(
        to_bytes(drawer_resp.into_body(), 1024 * 128)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();

    assert!(drawer_html.contains("content_markdown"));
    assert!(drawer_html.contains("audit-diff-cell"));
    assert!(drawer_html.contains("diff-table"));
    assert!(drawer_html.contains("diff-del"));
    assert!(drawer_html.contains("diff-add"));
    assert!(!drawer_html.contains("<script>alert(1)</script>"));
    assert!(drawer_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[sqlx::test(migrations = "./migrations")]
async fn branding_and_brand_logo_endpoint_support_custom_and_fallback_modes(pool: PgPool) {
    let default_cfg = test_config();
    seed_initial_data(&pool, &default_cfg).await.unwrap();

    let user_id = insert_user(
        &pool,
        "brand-user@example.com",
        "BrandPasswort123!",
        Role::Iso,
        None,
    )
    .await;
    let (sid, _) = create_session(&pool, user_id, None, None, 12)
        .await
        .unwrap();
    let cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&sid, &default_cfg.session_secret).unwrap()
    );

    let default_app = build_router(test_state(pool.clone(), default_cfg));

    let logo_404 = default_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/brand-logo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo_404.status(), StatusCode::NOT_FOUND);

    let login_default = default_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_default.status(), StatusCode::OK);
    let login_default_html = String::from_utf8(
        to_bytes(login_default.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let expected_version = format!("v{}", ins_isms::config::APP_VERSION);
    assert!(login_default_html.contains("<title>Anmeldung · ins-isms</title>"));
    assert!(login_default_html.contains("brand-mark"));
    assert!(!login_default_html.contains("src=\"/brand-logo\""));
    assert!(login_default_html.contains(&expected_version));

    let dir = tempfile::TempDir::new().unwrap();
    let svg_path = dir.path().join("custom.svg");
    std::fs::write(
        &svg_path,
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )
    .unwrap();

    let mut custom_cfg = (*test_config()).clone();
    custom_cfg.app_brand_name = "Beispielwerk ISMS".to_string();
    custom_cfg.app_brand_logo_path = Some(svg_path.clone());
    let custom_cfg = Arc::new(custom_cfg);

    let mut custom_state = test_state(pool, custom_cfg.clone());
    custom_state.brand_logo = ins_isms::state::load_brand_logo(Some(&svg_path));
    assert!(custom_state.brand_logo.is_some());

    let custom_app = build_router(custom_state);

    let logo_ok = custom_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/brand-logo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo_ok.status(), StatusCode::OK);
    assert_eq!(
        logo_ok.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/svg+xml"
    );
    assert_eq!(
        logo_ok
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        logo_ok.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );

    let dash_resp = custom_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash_resp.status(), StatusCode::OK);
    let dash_html = String::from_utf8(
        to_bytes(dash_resp.into_body(), 128 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(dash_html.contains("<title>Dashboard · Beispielwerk ISMS</title>"));
    assert!(dash_html.contains("src=\"/brand-logo\""));
    assert!(dash_html.contains("alt=\"Beispielwerk ISMS\""));
    assert!(dash_html.contains(&expected_version));
}

#[sqlx::test(migrations = "./migrations")]
async fn rendered_pages_omit_keyboard_shortcuts_and_kbd_badges(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();

    let user_id = insert_user(
        &pool,
        "ui-nokbd@example.com",
        "NoKbdPasswort123!",
        Role::Admin,
        None,
    )
    .await;
    let (sid, _) = create_session(&pool, user_id, None, None, 12)
        .await
        .unwrap();
    let cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&sid, &cfg.session_secret).unwrap()
    );

    let app = build_router(test_state(pool, cfg));

    let js_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/static/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_body = String::from_utf8(
        to_bytes(js_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!js_body.contains("keydown"));
    assert!(js_body.contains("showToast"));
    assert!(js_body.contains("data-copy-markdown"));

    for path in [
        "/",
        "/organization",
        "/organization/assets",
        "/settings/users",
        "/classification/assets",
        "/documents",
        "/risks",
        "/actions",
        "/incidents",
        "/audits",
        "/audit-logs",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} fehlgeschlagen");
        let html = String::from_utf8(
            to_bytes(resp.into_body(), 256 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!html.contains("<kbd"), "{path} enthält noch <kbd>");
        assert!(
            !html.contains("data-shortcut="),
            "{path} enthält noch data-shortcut"
        );
        assert!(
            !html.contains("keyboard.js"),
            "{path} referenziert noch keyboard.js"
        );
        assert!(
            html.contains("/static/app.js"),
            "{path} bindet /static/app.js nicht ein"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_can_change_user_email_invalidating_sessions_and_auditing(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();

    let admin_id = insert_user(
        &pool,
        "admin-email@example.com",
        "AdminPasswort123!",
        Role::Admin,
        None,
    )
    .await;
    let target_id = insert_user(
        &pool,
        "alt@example.com",
        "UserPasswort123!",
        Role::Employee,
        None,
    )
    .await;
    let other_id = insert_user(
        &pool,
        "belegt@example.com",
        "OtherPasswort123!",
        Role::Owner,
        None,
    )
    .await;

    let (admin_sid, admin_csrf) = create_session(&pool, admin_id, None, None, 12)
        .await
        .unwrap();
    let admin_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&admin_sid, &cfg.session_secret).unwrap()
    );

    let (target_sid, _) = create_session(&pool, target_id, None, None, 12)
        .await
        .unwrap();
    let target_cookie = format!(
        "ins_session={}",
        ins_isms::auth::session::sign_session_id(&target_sid, &cfg.session_secret).unwrap()
    );

    let app = build_router(test_state(pool.clone(), cfg));

    // Edit-Formular enthält editierbares E-Mail-Feld ohne disabled.
    let edit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/settings/users/{target_id}/edit"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edit_resp.status(), StatusCode::OK);
    let edit_html = String::from_utf8(
        to_bytes(edit_resp.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(edit_html.contains(r#"name="email""#));
    assert!(!edit_html.contains(r#"id="user_email" name="email" type="email" required maxlength="255" value="alt@example.com" disabled"#));

    // Nicht-Admins erhalten 403 Forbidden.
    for (role, email) in [
        (Role::Iso, "iso-rbac@example.com"),
        (Role::Owner, "owner-rbac@example.com"),
        (Role::Employee, "emp-rbac@example.com"),
        (Role::Auditor, "aud-rbac@example.com"),
    ] {
        let uid = insert_user(&pool, email, "RbacPasswort123!", role, None).await;
        let (sid, csrf) = create_session(&pool, uid, None, None, 12).await.unwrap();
        let cookie = format!(
            "ins_session={}",
            ins_isms::auth::session::sign_session_id(&sid, &app_secret_for_test()).unwrap()
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/settings/users/{target_id}"))
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, "http://localhost:8080")
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "email=hacked%40example.com&full_name=Test+User&role=employee",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Rolle {role:?} darf E-Mail nicht ändern"
        );
    }

    // Bereits vergebene E-Mail-Adresse liefert 422 Unprocessable Entity.
    let dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/settings/users/{target_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, "http://localhost:8080")
                .header("x-csrf-token", &admin_csrf)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=BELEGT%40EXAMPLE.COM&full_name=Test+User&role=employee",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Unveränderte E-Mail-Adresse (nur Großschreibung/Leerzeichen) ist ein No-Op für Sessions.
    let noop_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/settings/users/{target_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, "http://localhost:8080")
                .header("x-csrf-token", &admin_csrf)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=+ALT%40EXAMPLE.COM+&full_name=Test+User&role=employee",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(noop_resp.status(), StatusCode::SEE_OTHER);

    let still_valid = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/account")
                .header(header::COOKIE, &target_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(still_valid.status(), StatusCode::OK);

    // Admin ändert E-Mail auf neue Adresse (normalisiert auf Kleinschreibung).
    let update_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/settings/users/{target_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, "http://localhost:8080")
                .header("x-csrf-token", &admin_csrf)
                .header("hx-request", "true")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=+Neu.Name%40Example.COM+&full_name=Test+User&role=employee",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);
    let hx_trigger = update_resp
        .headers()
        .get("hx-trigger")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(hx_trigger.contains("Bestehende Sitzungen des Benutzers wurden beendet"));

    // Bestehende Session des geänderten Benutzers wurde invalidiert.
    let invalidated = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::COOKIE, &target_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalidated.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        invalidated.headers().get(header::LOCATION).unwrap(),
        &HeaderValue::from_static("/login")
    );

    // Login mit alter E-Mail schlägt fehl, Login mit neuer E-Mail gelingt.
    let old_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=alt%40example.com&password=UserPasswort123!",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);

    let new_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=neu.name%40example.com&password=UserPasswort123!",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_login.status(), StatusCode::SEE_OTHER);

    // Audit-Log enthält old_values.email und new_values.email und Hash-Chain bleibt gültig.
    let audit_row = sqlx::query(
        r#"
        SELECT old_values ->> 'email' AS old_email,
               new_values ->> 'email' AS new_email
        FROM audit_logs
        WHERE entity_type = 'users'
          AND entity_id = $1
          AND action = 'users.updated'
        ORDER BY id DESC
        LIMIT 1
        "#,
    )
    .bind(target_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    use sqlx::Row;
    assert_eq!(
        audit_row.try_get::<String, _>("old_email").unwrap(),
        "alt@example.com"
    );
    assert_eq!(
        audit_row.try_get::<String, _>("new_email").unwrap(),
        "neu.name@example.com"
    );

    // Anderer Benutzer bleibt unverändert.
    let other_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(other_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(other_email, "belegt@example.com");

    let chain_ok = verify_hash_chain(&pool).await.unwrap();
    assert_eq!(chain_ok.first_broken_id, None);
}

fn app_secret_for_test() -> Vec<u8> {
    b"0123456789abcdef0123456789abcdef".to_vec()
}
