pub mod assets;
pub mod diff;
pub mod middleware;
pub mod palette;

use askama::Template;
use axum::{
    http::HeaderMap,
    response::{Html, IntoResponse},
};

use crate::{
    auth::rbac::{CurrentUser, Role, is_htmx_request},
    config::APP_VERSION,
    error::AppError,
    state::AppState,
};

#[derive(Debug, Clone)]
pub struct ShellContext {
    pub title: String,
    pub section: String,
    pub active_nav: &'static str,
    pub user_name: String,
    pub user_role_label: &'static str,
    pub csrf_token: String,
    pub is_admin: bool,
    pub is_iso_or_admin: bool,
}

impl ShellContext {
    pub fn from_user(
        user: &CurrentUser,
        title: impl Into<String>,
        section: impl Into<String>,
        active_nav: &'static str,
    ) -> Self {
        Self {
            title: title.into(),
            section: section.into(),
            active_nav,
            user_name: user.full_name.clone(),
            user_role_label: role_label(user.role),
            csrf_token: user.csrf_token.clone(),
            is_admin: user.role.is_admin(),
            is_iso_or_admin: user.role.is_iso_or_admin(),
        }
    }
}

pub fn role_label(role: Role) -> &'static str {
    match role {
        Role::Admin => "Admin",
        Role::Iso => "ISB",
        Role::Owner => "Verantwortlicher",
        Role::Auditor => "Prüfer",
        Role::Employee => "Mitarbeitende",
    }
}

#[derive(Template)]
#[template(path = "base.html")]
struct BaseTemplate<'a> {
    title: String,
    section: String,
    active_nav: &'static str,
    user_name: String,
    user_role_label: &'static str,
    csrf_token: String,
    brand_name: &'a str,
    has_custom_brand_logo: bool,
    app_version: &'static str,
    doc_link_format: &'a str,
    content: String,
}

pub fn render_template<T: Template>(tpl: &T) -> Result<Html<String>, AppError> {
    let html = tpl
        .render()
        .map_err(|err| AppError::Internal(format!("Template-Rendering fehlgeschlagen: {err}")))?;
    Ok(Html(html))
}

pub fn render_page<T: Template>(
    headers: &HeaderMap,
    state: &AppState,
    shell: ShellContext,
    content_tpl: &T,
) -> Result<Html<String>, AppError> {
    let inner = content_tpl
        .render()
        .map_err(|err| AppError::Internal(format!("Template-Rendering fehlgeschlagen: {err}")))?;

    if is_htmx_request(headers) {
        return Ok(Html(inner));
    }

    let full = BaseTemplate {
        title: shell.title,
        section: shell.section,
        active_nav: shell.active_nav,
        user_name: shell.user_name,
        user_role_label: shell.user_role_label,
        csrf_token: shell.csrf_token,
        brand_name: &state.config.app_brand_name,
        has_custom_brand_logo: state.brand_logo.is_some(),
        app_version: APP_VERSION,
        doc_link_format: &state.config.app_doc_link_format,
        content: inner,
    }
    .render()
    .map_err(|err| AppError::Internal(format!("Shell-Rendering fehlgeschlagen: {err}")))?;

    Ok(Html(full))
}

pub fn with_toast(
    mut response: axum::response::Response,
    level: &str,
    message: &str,
) -> axum::response::Response {
    let payload = serde_json::json!({
        "showToast": {
            "level": level,
            "message": message,
        }
    });
    if let Ok(val) = axum::http::HeaderValue::from_str(&payload.to_string()) {
        response.headers_mut().insert("HX-Trigger", val);
    }
    response
}

pub fn hx_redirect_or_303(headers: &HeaderMap, target: &str) -> axum::response::Response {
    if is_htmx_request(headers) {
        let mut resp = (axum::http::StatusCode::OK, "").into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(target) {
            resp.headers_mut().insert("HX-Redirect", val);
        }
        resp
    } else {
        axum::response::Redirect::to(target).into_response()
    }
}

fn escape_markdown_link_text(text: &str) -> String {
    text.replace('[', "\\[").replace(']', "\\]")
}


pub fn format_doc_markdown_link(
    template: &str,
    code: Option<&str>,
    title: &str,
    url: &str,
) -> String {
    let escaped_title = escape_markdown_link_text(title);
    let Some(code_val) = code.map(str::trim).filter(|c| !c.is_empty()) else {
        return format!("[{escaped_title}]({url})");
    };
    let escaped_code = escape_markdown_link_text(code_val);
    let effective_template = if template.trim().is_empty() {
        crate::config::DEFAULT_DOC_LINK_FORMAT
    } else {
        template
    };

    let mut out = String::with_capacity(
        effective_template.len() + escaped_code.len() + escaped_title.len() + url.len(),
    );
    let mut rest = effective_template;
    while let Some(idx) = rest.find('{') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        if let Some(rem) = after.strip_prefix("{code}") {
            out.push_str(&escaped_code);
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("{title}") {
            out.push_str(&escaped_title);
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("{url}") {
            out.push_str(url);
            rest = rem;
        } else {
            out.push('{');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_doc_markdown_link_supports_custom_template_fallback_and_escaping() {
        assert_eq!(
            format_doc_markdown_link(
                "[{code}: {title}]({url})",
                Some("POL-001"),
                "Leitlinie [Entwurf]",
                "/documents/abc",
            ),
            r"[POL-001: Leitlinie \[Entwurf\]](/documents/abc)"
        );

        assert_eq!(
            format_doc_markdown_link(
                "[**`{code}:`** {title}]({url})",
                Some("RBK-001"),
                "3. Verbindliche Systemhärtung",
                "/documents/abc#systemhaertung",
            ),
            "[**`RBK-001:`** 3. Verbindliche Systemhärtung](/documents/abc#systemhaertung)"
        );

        assert_eq!(
            format_doc_markdown_link(
                "[**`{code}:`** {title}]({url})",
                None,
                "Abschnitt [1]",
                "/documents/abc#sec-1",
            ),
            r"[Abschnitt \[1\]](/documents/abc#sec-1)"
        );

        assert_eq!(
            format_doc_markdown_link(
                "[**`{code}:`** {title}]({url})",
                Some("   "),
                "Ohne Code",
                "/documents/abc",
            ),
            "[Ohne Code](/documents/abc)"
        );
    }
}
