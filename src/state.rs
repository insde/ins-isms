use std::{path::Path, sync::Arc};

use axum::body::Bytes;
use sqlx::PgPool;

use crate::{config::Config, storage::BlobStorage};

const MAX_BRAND_LOGO_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct BrandLogo {
    pub bytes: Bytes,
    pub content_type: &'static str,
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub storage: Arc<dyn BlobStorage>,
    pub brand_logo: Option<BrandLogo>,
}

/// if brand logo can not be found, or is broken, just write in log, but start normally
pub fn load_brand_logo(path: Option<&Path>) -> Option<BrandLogo> {
    let path = path?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let content_type = match ext.as_deref() {
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("jpg" | "jpeg") => "image/jpeg",
        _ => {
            tracing::warn!(
                path = %path.display(),
                "Brand-Logo hat ein nicht unterstütztes Dateiformat (erlaubt: svg, png, webp, jpg, jpeg); verwende Standard-Logo"
            );
            return None;
        }
    };

    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Brand-Logo konnte nicht gelesen werden; verwende Standard-Logo"
            );
            return None;
        }
    };

    if bytes.is_empty() {
        tracing::warn!(
            path = %path.display(),
            "Brand-Logo-Datei ist leer; verwende Standard-Logo"
        );
        return None;
    }

    if bytes.len() > MAX_BRAND_LOGO_BYTES {
        tracing::warn!(
            path = %path.display(),
            size_bytes = bytes.len(),
            max_bytes = MAX_BRAND_LOGO_BYTES,
            "Brand-Logo überschreitet die Maximalgröße von 2 MB; verwende Standard-Logo"
        );
        return None;
    }

    Some(BrandLogo {
        bytes: Bytes::from(bytes),
        content_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn load_brand_logo_handles_missing_and_invalid_files_gracefully() {
        assert!(load_brand_logo(None).is_none());

        let dir = TempDir::new().expect("temp dir");
        assert!(load_brand_logo(Some(&dir.path().join("missing.svg"))).is_none());

        let txt_path = dir.path().join("logo.txt");
        std::fs::write(&txt_path, b"not an image").unwrap();
        assert!(load_brand_logo(Some(&txt_path)).is_none());

        let empty_svg = dir.path().join("empty.svg");
        std::fs::write(&empty_svg, b"").unwrap();
        assert!(load_brand_logo(Some(&empty_svg)).is_none());

        let oversized = dir.path().join("big.png");
        std::fs::write(&oversized, vec![0u8; MAX_BRAND_LOGO_BYTES + 1]).unwrap();
        assert!(load_brand_logo(Some(&oversized)).is_none());
    }

    #[test]
    fn load_brand_logo_supports_expected_image_formats_case_insensitively() {
        let dir = TempDir::new().expect("temp dir");

        for (filename, expected_mime) in [
            ("logo.SVG", "image/svg+xml"),
            ("logo.png", "image/png"),
            ("logo.WebP", "image/webp"),
            ("logo.jpg", "image/jpeg"),
            ("logo.JPEG", "image/jpeg"),
        ] {
            let path = dir.path().join(filename);
            std::fs::write(&path, b"dummy-image-bytes").unwrap();
            let loaded = load_brand_logo(Some(&path)).expect("valid logo");
            assert_eq!(loaded.content_type, expected_mime);
            assert_eq!(loaded.bytes.as_ref(), b"dummy-image-bytes");
        }
    }
}
