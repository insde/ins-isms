use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use chrono_tz::Europe::Berlin;
use ins_isms::{
    auth::{
        password::hash_password,
        rbac::Role,
        session::{create_session, sign_session_id},
    },
    build_router,
    config::{AppEnv, Config, StorageBackendConfig},
    seed::{seed_initial_data, verify_policy_anchors_in_dir},
    state::AppState,
    storage::LocalBlobStorage,
};
use sqlx::{PgPool, Row};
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
        init_admin_email: Some("admin@example.com".to_string()),
        init_admin_password: Some("AdminStartPasswort123!".to_string()),
        oidc: None,
        storage: StorageBackendConfig::Local {
            path: PathBuf::from("./target/test-blobs"),
        },
        max_upload_bytes: 1024 * 1024,
        typst_bin_path: PathBuf::from("typst"),
        typst_font_paths: None,
        pdf_template_dir: None,
        seed_starter_content: true,
        seed_dir: PathBuf::from("seeds/example_pack"),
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

async fn create_user_with_session(
    pool: &PgPool,
    cfg: &Config,
    email: &str,
    role: Role,
    unit_id: Option<Uuid>,
) -> (Uuid, String, String) {
    let pw_hash = hash_password("SicheresTestPasswort123!").await.unwrap();
    let user_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO users (email, full_name, password_hash, role, organization_unit_id, is_active)
        VALUES ($1, $2, $3, $4, $5, TRUE)
        RETURNING id
        "#,
    )
    .bind(email)
    .bind(format!("User {email}"))
    .bind(pw_hash)
    .bind(role.as_str())
    .bind(unit_id)
    .fetch_one(pool)
    .await
    .unwrap();

    let (session_id, csrf) = create_session(pool, user_id, None, None, 12).await.unwrap();
    let signed = sign_session_id(&session_id, &cfg.session_secret).unwrap();
    (user_id, format!("ins_session={signed}"), csrf)
}

fn post_form(uri: &str, cookie: &str, csrf: &str, body: String) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("X-CSRF-Token", csrf)
        .header("HX-Request", "true")
        .header(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:8080"),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

fn create_policy_seed_dir() -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().unwrap();
    let policies = dir.path().join("policies");
    std::fs::create_dir_all(&policies).unwrap();

    let fixtures = [
        (
            "POL-001_leitlinie.md",
            "# Informationssicherheitsleitlinie\n\n\
             <a id=\"zielsetzung\"></a>\n## 1. Zielsetzung\nText.\n\n\
             <a id=\"schutzziele\"></a>\n## 2. Schutzziele\nText.\n\n\
             <a id=\"verantwortung-geschaeftsfuehrung\"></a>\n## 3. Verantwortung\nText.\n\n\
             <a id=\"organisation-rollen\"></a>\n## 4. Rollen\nText.\n\n\
             <a id=\"risikomanagement-pdca\"></a>\n## 5. PDCA\nText.\n",
        ),
        (
            "POL-002_zugriff.md",
            "# Zugriffs- und Passwortrichtlinie\n\n\
             <a id=\"passwort-regeln\"></a>\n## 1. Passwortregeln\nText.\n\n\
             <a id=\"mfa-pflicht\"></a>\n## 2. MFA\nText.\n\n\
             <a id=\"zugriffsrechte\"></a>\n## 3. Zugriffsrechte\nText.\n\n\
             <a id=\"admin-konten\"></a>\n## 4. Admin-Konten\nText.\n",
        ),
        (
            "POL-003_endgeraete.md",
            "# Endgeraete- und Homeoffice-Richtlinie\n\n\
             <a id=\"homeoffice\"></a>\n## 1. Homeoffice\nText.\n\n\
             <a id=\"endgeraete-sicherheit\"></a>\n## 2. Endgeraete\nText.\n\n\
             <a id=\"clean-desk\"></a>\n## 3. Clean Desk\nText.\n\n\
             <a id=\"datentraeger-transport\"></a>\n## 4. Transport\nText.\n",
        ),
        (
            "POL-004_vorfaelle.md",
            "# Richtlinie Sicherheitsvorfaelle\n\n\
             <a id=\"meldepflicht\"></a>\n## 1. Meldepflicht\nText.\n\n\
             <a id=\"meldewege\"></a>\n## 2. Meldewege\nText.\n\n\
             <a id=\"nis2-fristen\"></a>\n## 3. NIS2-Fristen\nText.\n\n\
             <a id=\"nachbereitung\"></a>\n## 4. Nachbereitung\nText.\n",
        ),
    ];

    for (name, content) in fixtures {
        std::fs::write(policies.join(name), content).unwrap();
    }

    dir
}

#[sqlx::test(migrations = "./migrations")]
async fn repeatable_starter_policy_seeding_with_verified_anchors(pool: PgPool) {
    let seed_tmp = create_policy_seed_dir();
    verify_policy_anchors_in_dir(seed_tmp.path()).unwrap();

    let mut cfg_val = (*test_config()).clone();
    cfg_val.seed_dir = seed_tmp.path().to_path_buf();
    let cfg = Arc::new(cfg_val);
    seed_initial_data(&pool, &cfg).await.unwrap();
    seed_initial_data(&pool, &cfg).await.unwrap();

    let doc_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM documents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(doc_count, 4);

    let rows = sqlx::query(
        r#"
        SELECT d.doc_code, dv.version_number, dv.status, dv.content_markdown
        FROM documents d
        JOIN document_versions dv ON dv.document_id = d.id
        ORDER BY d.doc_code ASC
        "#,
    )
    .fetch_all(&pool)
    .await
    .unwrap();

    assert_eq!(rows.len(), 4);
    for r in rows {
        assert_eq!(r.get::<String, _>("version_number"), "0.1");
        assert_eq!(r.get::<String, _>("status"), "draft");
        let md: String = r.get("content_markdown");
        assert!(md.contains(r#"<a id=""#));
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn atomic_approval_archives_previous_approved_and_sets_review_due(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (_iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-doc@example.com", Role::Iso, None).await;

    let doc_id: Uuid = sqlx::query_scalar("SELECT id FROM documents WHERE doc_code = 'DEMO-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let v1_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '0.1'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v1_id}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let next_review: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT next_review_due_at FROM documents WHERE id = $1")
            .bind(doc_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(next_review.is_some());

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            "version_number=1.0&change_summary=Erste+Vollversion".to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let v2_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '1.0'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v2_id}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let v1_status: String =
        sqlx::query_scalar("SELECT status FROM document_versions WHERE id = $1")
            .bind(v1_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let v2_status: String =
        sqlx::query_scalar("SELECT status FROM document_versions WHERE id = $1")
            .bind(v2_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(v1_status, "archived");
    assert_eq!(v2_status, "approved");

    let approved_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'document_versions.approved' AND entity_id = $1",
    )
    .bind(v2_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(approved_audit, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn immutability_blocks_editing_approved_or_archived_versions_with_409(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (_iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-immut@example.com", Role::Iso, None).await;

    let doc_id: Uuid = sqlx::query_scalar("SELECT id FROM documents WHERE doc_code = 'DEMO-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let vid: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '0.1'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{vid}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{vid}"),
            &iso_cookie,
            &iso_csrf,
            "content_markdown=Manipulierter+Inhalt".to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/documents/{doc_id}/versions/{vid}/edit"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn visibility_guards_block_drafts_for_auditor_and_employee_and_approve_for_owner(
    pool: PgPool,
) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (_aud_id, aud_cookie, _) =
        create_user_with_session(&pool, &cfg, "auditor-doc@example.com", Role::Auditor, None).await;
    let (_emp_id, emp_cookie, _) =
        create_user_with_session(&pool, &cfg, "emp-doc@example.com", Role::Employee, None).await;
    let (_own_id, own_cookie, own_csrf) =
        create_user_with_session(&pool, &cfg, "owner-doc@example.com", Role::Owner, None).await;

    let doc_id: Uuid = sqlx::query_scalar("SELECT id FROM documents WHERE doc_code = 'DEMO-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let vid: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '0.1'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    for cookie in [&aud_cookie, &emp_cookie] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/documents")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let html = String::from_utf8_lossy(&body);
        assert!(!html.contains("DEMO-001"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/documents/{doc_id}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/documents/{doc_id}?version={vid}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{vid}/approve"),
            &own_cookie,
            &own_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn acknowledgment_audit_log_and_url_scheme_validation_work(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (_iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-ack@example.com", Role::Iso, None).await;
    let (emp_id, emp_cookie, emp_csrf) =
        create_user_with_session(&pool, &cfg, "emp-ack@example.com", Role::Employee, None).await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels WHERE code = 'C2'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let resp = app
        .clone()
        .oneshot(post_form(
            "/documents",
            &iso_cookie,
            &iso_csrf,
            format!(
                "doc_code=RUN-999&title=Test&doc_type=runbook&source_type=external_link&classification_level_id={level_id}&external_url=javascript%3Aalert(1)"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. DEMO-001 freigeben und durch Employee bestätigen lassen
    let doc_id: Uuid = sqlx::query_scalar("SELECT id FROM documents WHERE doc_code = 'DEMO-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let vid: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '0.1'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{vid}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/acknowledge"),
            &emp_cookie,
            &emp_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let ack_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM document_acknowledgments WHERE document_version_id = $1 AND user_id = $2)",
    )
    .bind(vid)
    .bind(emp_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ack_exists);

    let ack_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'document.acknowledged' AND entity_id = $1",
    )
    .bind(vid.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ack_audit, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn scope_document_prefill_creation_versioning_approval_and_rbac(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (_iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-scope@example.com", Role::Iso, None).await;
    let (_aud_id, aud_cookie, _) = create_user_with_session(
        &pool,
        &cfg,
        "auditor-scope@example.com",
        Role::Auditor,
        None,
    )
    .await;
    let (_emp_id, emp_cookie, emp_csrf) =
        create_user_with_session(&pool, &cfg, "emp-scope@example.com", Role::Employee, None).await;

    // 1. Vorbefüllung bei GET /documents/new?doc_type=scope prüfen
    let new_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/documents/new?doc_type=scope")
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_resp.status(), StatusCode::OK);
    let new_html = String::from_utf8(
        to_bytes(new_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(new_html.contains(r#"<option value="scope" selected>"#));
    assert!(new_html.contains("# Geltungsbereich (Scope) des ISMS"));
    assert!(new_html.contains("## 1. Zweck und Geltungsbereich"));
    assert!(
        new_html.contains(
            "## 6. Schnittstellen, Abhängigkeiten und Abgrenzung (Shared Responsibility)"
        )
    );
    assert!(new_html.contains("## 7. Ausschlüsse"));
    assert!(new_html.contains("example.com"));

    // 2. Employee darf kein Scope-Dokument anlegen
    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels WHERE code = 'C2'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let emp_create = app
        .clone()
        .oneshot(post_form(
            "/documents",
            &emp_cookie,
            &emp_csrf,
            format!(
                "doc_code=SCP-EMP&title=Verboten&doc_type=scope&source_type=markdown_editor&classification_level_id={level_id}"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(emp_create.status(), StatusCode::FORBIDDEN);

    // 3. Scope-Dokument als ISB ohne manuellen Inhalt anlegen -> nutzt ISO-Scope-Vorlage
    let create_resp = app
        .clone()
        .oneshot(post_form(
            "/documents",
            &iso_cookie,
            &iso_csrf,
            format!(
                "doc_code=SCP-001&title=ISMS+Geltungsbereich&doc_type=scope&source_type=markdown_editor&classification_level_id={level_id}"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);

    let doc_row = sqlx::query("SELECT id, doc_type FROM documents WHERE doc_code = 'SCP-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let doc_id: Uuid = doc_row.get("id");
    assert_eq!(doc_row.get::<String, _>("doc_type"), "scope");

    let v01_row = sqlx::query(
        "SELECT id, status, content_markdown FROM document_versions WHERE document_id = $1 AND version_number = '0.1'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let v01_id: Uuid = v01_row.get("id");
    assert_eq!(v01_row.get::<String, _>("status"), "draft");
    let md: String = v01_row.get("content_markdown");
    assert!(md.contains("# Geltungsbereich (Scope) des ISMS"));
    assert!(md.contains("## 7. Ausschlüsse"));

    // 4. Filter ?doc_type=scope zeigt das Dokument mit deutscher Beschriftung
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/documents?doc_type=scope")
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_html = String::from_utf8(
        to_bytes(list_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(list_html.contains("SCP-001"));
    assert!(list_html.contains("Geltungsbereich (Scope)"));

    // 5. Auditor sieht Entwurf vor Freigabe nicht
    let aud_draft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_draft_resp.status(), StatusCode::NOT_FOUND);

    // 6. Freigeben, neue Version ableiten, bearbeiten und erneut freigeben
    let approve_v01 = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v01_id}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(approve_v01.status(), StatusCode::OK);

    let aud_approved_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_approved_resp.status(), StatusCode::OK);
    let view_html = String::from_utf8(
        to_bytes(aud_approved_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(view_html.contains("Geltungsbereich (Scope)"));
    assert!(view_html.contains("1. Zweck und Geltungsbereich"));

    let derive_resp = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            "version_number=1.0&change_summary=Standort+Muenchen+ergaenzt".to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(derive_resp.status(), StatusCode::OK);

    let v10_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '1.0'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let approve_v10 = app
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v10_id}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(approve_v10.status(), StatusCode::OK);

    let v01_status: String =
        sqlx::query_scalar("SELECT status FROM document_versions WHERE id = $1")
            .bind(v01_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let v10_status: String =
        sqlx::query_scalar("SELECT status FROM document_versions WHERE id = $1")
            .bind(v10_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(v01_status, "archived");
    assert_eq!(v10_status, "approved");
}

fn extract_hidden_csrf_token(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html
        .find(marker)
        .expect("Formular muss input[name=\"csrf_token\"] enthalten")
        + marker.len();
    let end = html[start..]
        .find('"')
        .expect("Schließendes Anführungszeichen für csrf_token erwartet");
    html[start..start + end].to_string()
}

fn build_multipart_document_body(
    boundary: &str,
    csrf_field: Option<&str>,
    doc_code: &str,
    level_id: &str,
) -> Vec<u8> {
    let mut parts: Vec<(&str, &str)> = Vec::new();
    if let Some(tok) = csrf_field {
        parts.push(("csrf_token", tok));
    }
    parts.extend([
        ("doc_code", doc_code),
        ("title", "ISMS Geltungsbereich (Browser-Submit)"),
        ("doc_type", "scope"),
        ("source_type", "markdown_editor"),
        ("classification_level_id", level_id),
        ("review_interval_months", "12"),
        (
            "content_markdown",
            "# Geltungsbereich\n\n## 1. Zweck\nTest über multipart/form-data.",
        ),
    ]);

    let mut body = Vec::new();
    for (name, val) in parts {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

#[sqlx::test(migrations = "./migrations")]
async fn create_document_multipart_accepts_form_csrf_and_rejects_missing_or_invalid(pool: PgPool) {
    let cfg = test_config();
    let state = test_state(pool.clone(), cfg.clone());
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(state);

    let (_iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "isb-csrf@example.com", Role::Iso, None).await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels ORDER BY rank ASC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    // 1. Formularseite laden und gerendertes Hidden-CSRF-Token extrahieren
    let form_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/documents/new?doc_type=scope")
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(form_resp.status(), StatusCode::OK);
    let form_html = String::from_utf8(
        to_bytes(form_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let extracted_csrf = extract_hidden_csrf_token(&form_html);
    assert_eq!(extracted_csrf, iso_csrf);

    let boundary = "----insisms-csrf-multipart-boundary";

    // 2. Erfolgreicher multipart/form-data POST ohne X-CSRF-Token-Header (nur Form-Feld)
    let ok_body = build_multipart_document_body(
        boundary,
        Some(&extracted_csrf),
        "SCP-001",
        &level_id.to_string(),
    );
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/documents")
                .header(header::COOKIE, &iso_cookie)
                .header(
                    header::ORIGIN,
                    HeaderValue::from_static("http://localhost:8080"),
                )
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(ok_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::SEE_OTHER);

    let created_type: String =
        sqlx::query_scalar("SELECT doc_type FROM documents WHERE doc_code = 'SCP-001'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(created_type, "scope");

    // 3. Fehlendes CSRF-Token wird mit 403 Forbidden abgelehnt
    let missing_body =
        build_multipart_document_body(boundary, None, "SCP-002", &level_id.to_string());
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/documents")
                .header(header::COOKIE, &iso_cookie)
                .header(
                    header::ORIGIN,
                    HeaderValue::from_static("http://localhost:8080"),
                )
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(missing_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::FORBIDDEN);

    // 4. Ungültiges CSRF-Token wird mit 403 Forbidden abgelehnt
    let invalid_body = build_multipart_document_body(
        boundary,
        Some("ungueltiges-token"),
        "SCP-003",
        &level_id.to_string(),
    );
    let invalid_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/documents")
                .header(header::COOKIE, &iso_cookie)
                .header(
                    header::ORIGIN,
                    HeaderValue::from_static("http://localhost:8080"),
                )
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(invalid_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_resp.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn document_view_and_drawer_render_markdown_copy_attributes_with_escaped_brackets(
    pool: PgPool,
) {
    let cfg = test_config();
    let state = test_state(pool.clone(), cfg.clone());
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(state);

    let (iso_id, iso_cookie, _) =
        create_user_with_session(&pool, &cfg, "isb-mdcopy@example.com", Role::Iso, None).await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels ORDER BY rank ASC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    let doc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO documents (doc_code, title, doc_type, source_type, classification_level_id, owner_user_id)
        VALUES ('RBK-900', 'Systemhärtung [Produktion]', 'runbook', 'markdown_editor', $1, $2)
        RETURNING id
        "#,
    )
    .bind(level_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let _version_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, author_id)
        VALUES ($1, '1.0', 'approved', E'<a id="systemhaertung"></a>\n## 3. Verbindliche Systemhärtung\n\nVorgaben für example.com.', $2)
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let expected_attr = format!(
        r#"data-copy-markdown="[RBK-900: Systemhärtung \[Produktion\]](/documents/{doc_id})""#
    );

    let view_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(view_resp.status(), StatusCode::OK);
    let view_html = String::from_utf8(
        to_bytes(view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(view_html.contains(&expected_attr));
    assert!(view_html.contains(r#"data-doc-code="RBK-900""#));
    assert!(view_html.contains(&format!(r#"data-doc-url="/documents/{doc_id}""#)));

    let drawer_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/drawer"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drawer_resp.status(), StatusCode::OK);
    let drawer_html = String::from_utf8(
        to_bytes(drawer_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(drawer_html.contains(&expected_attr));
}

#[sqlx::test(migrations = "./migrations")]
async fn document_version_diff_renders_side_by_side_changes_and_enforces_visibility(pool: PgPool) {
    let cfg = test_config();
    let state = test_state(pool.clone(), cfg.clone());
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(state);

    let (iso_id, iso_cookie, _) =
        create_user_with_session(&pool, &cfg, "isb-diff@example.com", Role::Iso, None).await;
    let (_, auditor_cookie, _) =
        create_user_with_session(&pool, &cfg, "aud-diff@example.com", Role::Auditor, None).await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels ORDER BY rank ASC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    let doc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO documents (doc_code, title, doc_type, source_type, classification_level_id, owner_user_id)
        VALUES ('POL-DIFF-1', 'Backup-Richtlinie', 'policy', 'markdown_editor', $1, $2)
        RETURNING id
        "#,
    )
    .bind(level_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let v1_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, change_summary, author_id, created_at)
        VALUES ($1, '0.1', 'approved', E'# Backup-Richtlinie\n\nTägliche Sicherung für example.com.\nAufbewahrung: 14 Tage.\n', 'Erstfassung', $2, NOW() - INTERVAL '1 hour')
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let v2_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, change_summary, author_id, created_at)
        VALUES ($1, '0.2', 'draft', E'# Backup-Richtlinie\n\nTägliche Sicherung für example.com.\nAufbewahrung: 30 Tage.\nZusatz: Offsite-Replikation aktiv.\n', 'Aufbewahrung erhöht', $2, NOW())
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let view_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(view_resp.status(), StatusCode::OK);
    let view_html = String::from_utf8(
        to_bytes(view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(view_html.contains(&format!(
        "/documents/{doc_id}/diff?from={v1_id}&amp;to={v2_id}"
    )));

    let diff_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/diff?from={v1_id}&to={v2_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff_resp.status(), StatusCode::OK);
    let diff_html = String::from_utf8(
        to_bytes(diff_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(diff_html.contains("diff-table"));
    assert!(diff_html.contains("diff-del"));
    assert!(diff_html.contains("diff-add"));
    assert!(diff_html.contains("14"));
    assert!(diff_html.contains("30"));
    assert!(diff_html.contains("Offsite-Replikation aktiv."));

    let same_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/diff?from={v1_id}&to={v1_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_resp.status(), StatusCode::OK);
    let same_html = String::from_utf8(
        to_bytes(same_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        same_html
            .contains("Keine inhaltlichen Änderungen im Markdown-Text zwischen diesen Versionen.")
    );

    let auditor_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/diff?from={v1_id}&to={v2_id}"))
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auditor_resp.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn single_active_draft_descending_history_and_header_badges(pool: PgPool) {
    let cfg = test_config();
    seed_initial_data(&pool, &cfg).await.unwrap();
    let app = build_router(test_state(pool.clone(), cfg.clone()));

    let (iso_id, iso_cookie, iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-ver@example.com", Role::Iso, None).await;

    let level_id: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels ORDER BY rank ASC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    let doc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO documents (doc_code, title, doc_type, source_type, classification_level_id, owner_user_id)
        VALUES ('POL-VER-1', 'Versionierungs-Test', 'policy', 'markdown_editor', $1, $2)
        RETURNING id
        "#,
    )
    .bind(level_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let v0_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, change_summary, author_id, created_at)
        VALUES ($1, '0.0', 'draft', '# Altentwurf', 'Legacy-Entwurf', $2, NOW() - INTERVAL '2 hours')
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let v1_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, change_summary, author_id, created_at)
        VALUES ($1, '0.1', 'draft', '# Erstfassung', 'Erstfassung', $2, NOW() - INTERVAL '1 hour')
        RETURNING id
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Solange v0.1 Entwurf ist, darf kein weiterer Entwurf abgeleitet werden
    let blocked_derive = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(blocked_derive.status(), StatusCode::CONFLICT);

    // v0.1 freigeben -> jetzt darf v0.2 abgeleitet werden
    let approve_v1 = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v1_id}/approve"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(approve_v1.status(), StatusCode::OK);

    let approved_view_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let approved_html = String::from_utf8(
        to_bytes(approved_view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(approved_html.contains("Neue Entwurfsversion ableiten"));
    assert!(!approved_html.contains("Entwurf bearbeiten"));

    let derive_v2 = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(derive_v2.status(), StatusCode::OK);

    let v2_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM document_versions WHERE document_id = $1 AND version_number = '0.2'",
    )
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Zweiter Ableitungsversuch bei offenem Entwurf v0.2 wird blockiert
    let second_derive = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(second_derive.status(), StatusCode::CONFLICT);

    // Ansicht zeigt v0.1 als aktiv, im Kopf aber zweites Badge für v0.2 und „Entwurf bearbeiten“
    let view_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(view_resp.status(), StatusCode::OK);
    let view_html = String::from_utf8(
        to_bytes(view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();

    assert!(view_html.contains(&format!("/documents/{doc_id}?version={v2_id}")));
    assert!(view_html.contains("v0.2 · Entwurf"));
    assert!(view_html.contains(&format!("/documents/{doc_id}/versions/{v2_id}/edit")));
    assert!(view_html.contains("Entwurf bearbeiten"));
    assert!(!view_html.contains("Neue Entwurfsversion ableiten"));

    // Versionshistorie absteigend: v0.2 vor v0.1 vor v0.0
    let pos_v2 = view_html.find("<strong>v0.2</strong>").unwrap();
    let pos_v1 = view_html.find("<strong>v0.1</strong>").unwrap();
    let pos_v0 = view_html.find("<strong>v0.0</strong>").unwrap();
    assert!(pos_v2 < pos_v1 && pos_v1 < pos_v0);

    // Älterer Entwurf v0.0 hat keinen Bearbeiten-Link in der Tabelle und ist nicht editierbar
    assert!(!view_html.contains(&format!("/documents/{doc_id}/versions/{v0_id}/edit")));

    let edit_old_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/versions/{v0_id}/edit"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edit_old_get.status(), StatusCode::CONFLICT);

    let edit_old_post = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v0_id}"),
            &iso_cookie,
            &iso_csrf,
            "content_markdown=Manipuliert".to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(edit_old_post.status(), StatusCode::CONFLICT);

    // v0.2 zur Prüfung einreichen -> weiterhin kein neuer Entwurf und nicht mehr direkt editierbar
    let submit_v2 = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions/{v2_id}/submit-review"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(submit_v2.status(), StatusCode::OK);

    let derive_while_review = app
        .clone()
        .oneshot(post_form(
            &format!("/documents/{doc_id}/versions"),
            &iso_cookie,
            &iso_csrf,
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(derive_while_review.status(), StatusCode::CONFLICT);

    let edit_review_get = app
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/versions/{v2_id}/edit"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edit_review_get.status(), StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn custom_doc_link_format_renders_on_body_and_document_copy_buttons(pool: PgPool) {
    let mut cfg = (*test_config()).clone();
    cfg.app_doc_link_format = "[**`{code}:`** {title}]({url})".to_string();
    let cfg = Arc::new(cfg);

    seed_initial_data(&pool, &cfg).await.unwrap();
    let (iso_id, iso_cookie, _iso_csrf) =
        create_user_with_session(&pool, &cfg, "iso-fmt@example.com", Role::Iso, None).await;
    let app = build_router(test_state(pool.clone(), cfg));

    let level_c2: Uuid =
        sqlx::query_scalar("SELECT id FROM classification_levels WHERE code = 'C2'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let doc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO documents (doc_code, title, doc_type, source_type, classification_level_id, owner_user_id)
        VALUES ('DOC-FMT-1', 'Richtlinie [Entwurf]', 'policy', 'markdown_editor', $1, $2)
        RETURNING id
        "#,
    )
    .bind(level_c2)
    .bind(iso_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO document_versions (document_id, version_number, status, content_markdown, change_summary, author_id)
        VALUES ($1, '0.1', 'draft', '## 1. Zweck\n\nInhalt.', 'Erstentwurf', $2)
        "#,
    )
    .bind(doc_id)
    .bind(iso_id)
    .execute(&pool)
    .await
    .unwrap();

    let expected_md = format!(r#"[**`DOC-FMT-1:`** Richtlinie \[Entwurf\]](/documents/{doc_id})"#);

    let view_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(view_resp.status(), StatusCode::OK);
    let view_html = String::from_utf8(
        to_bytes(view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        view_html.contains(r#"data-doc-link-format="[**`{code}:`** {title}]({url})""#),
        "body muss konfiguriertes data-doc-link-format tragen"
    );
    assert!(
        view_html.contains(&format!(r#"data-copy-markdown="{expected_md}""#)),
        "Dokumentansicht muss formatierten Copy-Link rendern"
    );

    let drawer_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/documents/{doc_id}/drawer"))
                .header(header::COOKIE, &iso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drawer_resp.status(), StatusCode::OK);
    let drawer_html = String::from_utf8(
        to_bytes(drawer_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        drawer_html.contains(&format!(r#"data-copy-markdown="{expected_md}""#)),
        "Dokument-Drawer muss formatierten Copy-Link rendern"
    );
}
