use std::fmt::Write;

use similar::{ChangeTag, DiffOp, TextDiff};

#[derive(Debug, Clone)]
pub struct SideBySideDiff {
    pub has_changes: bool,
    pub html: String,
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn normalize_line_endings(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "\n")
}

fn strip_eol(line: &str) -> &str {
    line.trim_end_matches('\n')
}

fn format_skipped_label(count: usize) -> String {
    if count == 1 {
        "… 1 unveränderte Zeile …".to_string()
    } else {
        format!("… {count} unveränderte Zeilen …")
    }
}

fn render_separator_row(out: &mut String, count: usize) {
    if count == 0 {
        return;
    }
    let _ = writeln!(
        out,
        r#"<tr class="diff-hunk-sep"><td colspan="4">{}</td></tr>"#,
        format_skipped_label(count)
    );
}

fn render_inline_pair(old_line: &str, new_line: &str) -> (String, String) {
    let old_clean = strip_eol(old_line);
    let new_clean = strip_eol(new_line);
    let word_diff = TextDiff::from_words(old_clean, new_clean);

    let mut left = String::new();
    let mut right = String::new();

    for change in word_diff.iter_all_changes() {
        let escaped = escape_html(change.value());
        match change.tag() {
            ChangeTag::Equal => {
                left.push_str(&escaped);
                right.push_str(&escaped);
            }
            ChangeTag::Delete => {
                let _ = write!(left, r#"<span class="diff-inline-del">{escaped}</span>"#);
            }
            ChangeTag::Insert => {
                let _ = write!(right, r#"<span class="diff-inline-add">{escaped}</span>"#);
            }
        }
    }

    (left, right)
}

fn push_row(
    out: &mut String,
    left_no: Option<usize>,
    left_class: &str,
    left_html: &str,
    right_no: Option<usize>,
    right_class: &str,
    right_html: &str,
) {
    let left_num = left_no.map(|n| n.to_string()).unwrap_or_default();
    let right_num = right_no.map(|n| n.to_string()).unwrap_or_default();
    let _ = writeln!(
        out,
        r#"<tr><td class="diff-gutter {left_class}">{left_num}</td><td class="diff-side-old {left_class}"><code>{left_html}</code></td><td class="diff-gutter {right_class}">{right_num}</td><td class="diff-side-new {right_class}"><code>{right_html}</code></td></tr>"#,
    );
}

pub fn render_side_by_side_diff(
    old_text: &str,
    new_text: &str,
    old_label: &str,
    new_label: &str,
    context_lines: usize,
) -> SideBySideDiff {
    let old_norm = normalize_line_endings(old_text);
    let new_norm = normalize_line_endings(new_text);

    if old_norm == new_norm {
        return SideBySideDiff {
            has_changes: false,
            html: String::new(),
        };
    }

    let diff = TextDiff::from_lines(&old_norm, &new_norm);
    let hunks = diff.grouped_ops(context_lines);
    let has_changes = hunks
        .iter()
        .flatten()
        .any(|op| !matches!(op, DiffOp::Equal { .. }));

    if !has_changes {
        return SideBySideDiff {
            has_changes: false,
            html: String::new(),
        };
    }

    let old_slices = diff.old_slices();
    let new_slices = diff.new_slices();

    let mut out = String::new();
    let _ = writeln!(
        out,
        r#"<div class="diff-container"><table class="diff-table"><thead><tr><th class="diff-gutter" aria-label="Zeile Alt">#</th><th class="diff-side-old">{}</th><th class="diff-gutter" aria-label="Zeile Neu">#</th><th class="diff-side-new">{}</th></tr></thead><tbody>"#,
        escape_html(old_label),
        escape_html(new_label),
    );

    let mut prev_old_end = 0usize;

    for hunk in &hunks {
        if let Some(first_op) = hunk.first() {
            let start = first_op.old_range().start;
            render_separator_row(&mut out, start.saturating_sub(prev_old_end));
        }

        for op in hunk {
            match *op {
                DiffOp::Equal {
                    old_index,
                    new_index,
                    len,
                } => {
                    for offset in 0..len {
                        let old_idx = old_index + offset;
                        let new_idx = new_index + offset;
                        let text = escape_html(strip_eol(old_slices[old_idx]));
                        push_row(
                            &mut out,
                            Some(old_idx + 1),
                            "diff-ctx",
                            &text,
                            Some(new_idx + 1),
                            "diff-ctx",
                            &text,
                        );
                    }
                }
                DiffOp::Delete {
                    old_index, old_len, ..
                } => {
                    for offset in 0..old_len {
                        let old_idx = old_index + offset;
                        let text = escape_html(strip_eol(old_slices[old_idx]));
                        push_row(
                            &mut out,
                            Some(old_idx + 1),
                            "diff-del",
                            &text,
                            None,
                            "diff-empty",
                            "",
                        );
                    }
                }
                DiffOp::Insert {
                    new_index, new_len, ..
                } => {
                    for offset in 0..new_len {
                        let new_idx = new_index + offset;
                        let text = escape_html(strip_eol(new_slices[new_idx]));
                        push_row(
                            &mut out,
                            None,
                            "diff-empty",
                            "",
                            Some(new_idx + 1),
                            "diff-add",
                            &text,
                        );
                    }
                }
                DiffOp::Replace {
                    old_index,
                    old_len,
                    new_index,
                    new_len,
                } => {
                    let paired = old_len.max(new_len);
                    for offset in 0..paired {
                        match (offset < old_len, offset < new_len) {
                            (true, true) => {
                                let old_idx = old_index + offset;
                                let new_idx = new_index + offset;
                                let (left_html, right_html) =
                                    render_inline_pair(old_slices[old_idx], new_slices[new_idx]);
                                push_row(
                                    &mut out,
                                    Some(old_idx + 1),
                                    "diff-del",
                                    &left_html,
                                    Some(new_idx + 1),
                                    "diff-add",
                                    &right_html,
                                );
                            }
                            (true, false) => {
                                let old_idx = old_index + offset;
                                let text = escape_html(strip_eol(old_slices[old_idx]));
                                push_row(
                                    &mut out,
                                    Some(old_idx + 1),
                                    "diff-del",
                                    &text,
                                    None,
                                    "diff-empty",
                                    "",
                                );
                            }
                            (false, true) => {
                                let new_idx = new_index + offset;
                                let text = escape_html(strip_eol(new_slices[new_idx]));
                                push_row(
                                    &mut out,
                                    None,
                                    "diff-empty",
                                    "",
                                    Some(new_idx + 1),
                                    "diff-add",
                                    &text,
                                );
                            }
                            (false, false) => {}
                        }
                    }
                }
            }
        }

        if let Some(last_op) = hunk.last() {
            prev_old_end = last_op.old_range().end;
        }
    }

    render_separator_row(&mut out, old_slices.len().saturating_sub(prev_old_end));
    out.push_str("</tbody></table></div>");

    SideBySideDiff {
        has_changes: true,
        html: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_texts_report_no_changes() {
        let diff = render_side_by_side_diff(
            "Zeile 1\r\nZeile 2\n",
            "Zeile 1\nZeile 2\n",
            "Vorher",
            "Nachher",
            3,
        );
        assert!(!diff.has_changes);
        assert!(diff.html.is_empty());
    }

    #[test]
    fn renders_added_removed_and_inline_changed_lines() {
        let old = "# Titel\nAlte Zeile\nWird entfernt\n";
        let new = "# Titel\nNeue Zeile\nZusatzzeile\n";
        let diff = render_side_by_side_diff(old, new, "v0.1", "v0.2", 3);

        assert!(diff.has_changes);
        assert!(diff.html.contains("diff-del"));
        assert!(diff.html.contains("diff-add"));
        assert!(diff.html.contains("diff-inline-del"));
        assert!(diff.html.contains("diff-inline-add"));
        assert!(diff.html.contains("v0.1"));
        assert!(diff.html.contains("v0.2"));
    }

    #[test]
    fn collapses_large_unchanged_blocks_with_context() {
        let mut old_lines: Vec<String> = (1..=20).map(|i| format!("Zeile {i}")).collect();
        let mut new_lines = old_lines.clone();
        old_lines[10] = "Alt 11".to_string();
        new_lines[10] = "Neu 11".to_string();

        let diff = render_side_by_side_diff(
            &old_lines.join("\n"),
            &new_lines.join("\n"),
            "Alt",
            "Neu",
            3,
        );

        assert!(diff.has_changes);
        assert!(diff.html.contains("diff-hunk-sep"));
        assert!(diff.html.contains("unveränderte Zeilen"));
        assert!(!diff.html.contains("Zeile 1<"));
        assert!(diff.html.contains("Zeile 8"));
        assert!(diff.html.contains("Zeile 14"));
    }

    #[test]
    fn escapes_html_in_diff_output_to_prevent_xss() {
        let old = "<script>alert('alt')</script>\n";
        let new = "<img src=x onerror=\"alert(1)\">\n";
        let diff = render_side_by_side_diff(old, new, "Alt", "Neu", 3);

        assert!(diff.has_changes);
        assert!(!diff.html.contains("<script>"));
        assert!(!diff.html.contains("<img"));
        assert!(diff.html.contains("&lt;script&gt;"));
        assert!(diff.html.contains("&lt;img"));
    }
}
