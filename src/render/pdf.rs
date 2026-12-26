use crate::op_client::VaultSummary;
use crate::schema::gaps::GapTracker;
use crate::schema::normalize::{FieldKind, NormalizedField, NormalizedItem};
use crate::security::locked_mem::LockedBytes;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use pdf_writer::types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap};
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
use std::collections::BTreeMap;
use std::io::Write;
use ttf_parser::Face;
use zeroize::Zeroize;

const FONT_REGULAR_BYTES: &[u8] = include_bytes!("../../assets/fonts/IBMPlexMono-Regular.ttf");
const FONT_BOLD_BYTES: &[u8] = include_bytes!("../../assets/fonts/IBMPlexMono-Bold.ttf");

const MM_TO_PT: f32 = 72.0 / 25.4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaperSize {
    Letter,
    A4,
}

impl PaperSize {
    pub fn dimensions_pt(self) -> (f32, f32) {
        match self {
            PaperSize::Letter => (612.0, 792.0), // 8.5 x 11 in
            PaperSize::A4 => (595.28, 841.89),   // 210 x 297 mm
        }
    }
}

pub struct DocumentMeta {
    pub generated_utc: String,
    pub account_label: String,
    pub include_archive: bool,
    pub excluded_vault_names: Vec<String>,
    pub since_label: Option<String>,
    pub since_cutoff_rfc3339: Option<String>,
    pub next_update_cmd: Option<String>,
    pub paper: PaperSize,
    pub two_up: bool,
    pub duplex: bool,
    pub booklet: bool,
    pub preview_mode: bool,
    pub sample_mode: bool,
}

pub struct RenderedPdf {
    pub bytes: LockedBytes,
    /// Number of physical paper sheets (equals PDF sides in 1-up/2-up; ceil(sides/2) in duplex booklet).
    pub sheet_count: usize,
    /// Number of PDF pages/sides emitted (equals logical pages in 1-up; ceil(logical/2) in 2-up; multiple of 2 in booklet).
    pub pdf_sides: usize,
    /// Number of logical pages (for TOC & display).
    pub page_count: usize,
}

#[derive(Clone)]
enum DrawOp {
    Text {
        x: f32,
        y: f32,
        size: f32,
        bold: bool,
        text: String,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        width: f32,
        gray: f32,
    },
    RectStroke {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        width: f32,
        gray: f32,
    },
}

impl Drop for DrawOp {
    fn drop(&mut self) {
        if let DrawOp::Text { text, .. } = self {
            text.zeroize();
        }
    }
}

#[derive(Clone)]
struct PageCanvas {
    header_left: String,
    header_right: String,
    first_letter: Option<char>,
    last_letter: Option<char>,
    ops: Vec<DrawOp>,
}

impl PageCanvas {
    fn new(header_left: impl Into<String>) -> Self {
        Self {
            header_left: header_left.into(),
            header_right: String::new(),
            first_letter: None,
            last_letter: None,
            ops: Vec::new(),
        }
    }

    fn record_item_title(&mut self, title: &str) {
        let ch = title
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or('#');
        if self.first_letter.is_none() {
            self.first_letter = Some(ch);
        }
        self.last_letter = Some(ch);
        self.header_right = match (self.first_letter, self.last_letter) {
            (Some(a), Some(b)) if a == b => format!("{a}"),
            (Some(a), Some(b)) => format!("{a} – {b}"),
            _ => String::new(),
        };
    }
}

struct TocEntry {
    vault_name: String,
    item_title: String,
    category: String,
    rel_page: usize,
}

struct LayoutConfig {
    /// Logical portrait page width & height (always full A4 or Letter portrait).
    page_w: f32,
    page_h: f32,
    /// Physical PDF media box width & height (landscape dimensions when `two_up` or `booklet`).
    sheet_w: f32,
    sheet_h: f32,
    two_up: bool,
    booklet: bool,
    margin_x: f32,
    margin_top: f32,
    margin_bottom: f32,
    content_w: f32,
    char_ratio: f32, // advance_width / units_per_em for IBM Plex Mono (0.6)
}

impl LayoutConfig {
    fn new(paper: PaperSize, two_up: bool, booklet: bool) -> Self {
        let is_two_up = two_up || booklet;
        let (pw, ph) = paper.dimensions_pt();
        let (sheet_w, sheet_h) = if is_two_up { (ph, pw) } else { (pw, ph) };
        let margin_x = 20.0 * MM_TO_PT;
        let margin_top = 18.0 * MM_TO_PT;
        let margin_bottom = 16.0 * MM_TO_PT;
        Self {
            page_w: pw,
            page_h: ph,
            sheet_w,
            sheet_h,
            two_up: is_two_up,
            booklet,
            margin_x,
            margin_top,
            margin_bottom,
            content_w: pw - 2.0 * margin_x,
            char_ratio: 0.6,
        }
    }

    fn top_y(&self) -> f32 {
        self.page_h - self.margin_top - 16.0
    }

    fn bottom_y(&self) -> f32 {
        self.margin_bottom + 16.0
    }

    fn chars_per_line(&self, font_size: f32, width: f32) -> usize {
        ((width / (font_size * self.char_ratio)).floor() as usize).max(16)
    }
}

/// Compute saddle-stitch booklet imposition pairs `(left_page_opt, right_page_opt)`
/// (0-based indices into `pages`, `None` for padded blank pages) in front/back side order:
/// Side 0 = Sheet 1 Front `[M-1, 0]`, Side 1 = Sheet 1 Back `[1, M-2]`, etc.
pub fn booklet_side_pairs(logical_page_count: usize) -> Vec<(Option<usize>, Option<usize>)> {
    if logical_page_count == 0 {
        return Vec::new();
    }
    let padded = logical_page_count.div_ceil(4) * 4;
    let sheets = padded / 4;
    let mut sides = Vec::with_capacity(sheets * 2);
    let idx = |p: usize| (p < logical_page_count).then_some(p);

    for s in 0..sheets {
        // Front: [Left = padded - 1 - 2*s, Right = 2*s]
        sides.push((idx(padded - 1 - 2 * s), idx(2 * s)));
        // Back:  [Left = 2*s + 1, Right = padded - 2 - 2*s]
        sides.push((idx(2 * s + 1), idx(padded - 2 - 2 * s)));
    }
    sides
}

/// Render the full 2-pass PDF in memory and return it wrapped in `LockedBytes`.
pub fn render_pdf(
    meta: &DocumentMeta,
    vault_groups: &[(VaultSummary, Vec<NormalizedItem>)],
    gaps: &GapTracker,
) -> Result<RenderedPdf, String> {
    let cfg = LayoutConfig::new(meta.paper, meta.two_up, meta.booklet);
    let all_pages = build_all_pages(&cfg, meta, vault_groups, gaps);
    let total_pages = all_pages.len();
    let (pdf_sides, sheet_count) = if cfg.booklet {
        let padded = total_pages.div_ceil(4) * 4;
        (padded / 2, padded / 4)
    } else if cfg.two_up {
        let sides = total_pages.div_ceil(2);
        let sheets = if meta.duplex {
            sides.div_ceil(2)
        } else {
            sides
        };
        (sides, sheets)
    } else {
        let sheets = if meta.duplex {
            total_pages.div_ceil(2)
        } else {
            total_pages
        };
        (total_pages, sheets)
    };
    let pdf_vec = serialize_pdf(&cfg, meta, &all_pages, total_pages)?;

    Ok(RenderedPdf {
        bytes: LockedBytes::from_vec(pdf_vec),
        sheet_count,
        pdf_sides,
        page_count: total_pages,
    })
}

fn build_all_pages(
    cfg: &LayoutConfig,
    meta: &DocumentMeta,
    vault_groups: &[(VaultSummary, Vec<NormalizedItem>)],
    gaps: &GapTracker,
) -> Vec<PageCanvas> {
    // Pass 1: Lay out all vault sections & items, recording relative page numbers for TOC.
    let (content_pages, toc_entries) =
        layout_vault_sections(cfg, vault_groups, meta.since_cutoff_rfc3339.as_deref());

    // Cover Page (Page 1).
    let cover_page = layout_cover_page(cfg, meta, vault_groups, gaps);

    // Auto-skip Table of Contents for tiny documents / small incremental addendums (<= 10 items).
    let total_items: usize = vault_groups.iter().map(|(_, items)| items.len()).sum();
    let toc_pages = if total_items <= 10 {
        Vec::new()
    } else {
        let toc_probe = layout_toc_pages(cfg, &toc_entries, 2);
        let content_start_page = 1 + toc_probe.len() + 1;
        layout_toc_pages(cfg, &toc_entries, content_start_page)
    };

    let mut all_pages = Vec::with_capacity(1 + toc_pages.len() + content_pages.len());
    all_pages.push(cover_page);
    all_pages.extend(toc_pages);
    all_pages.extend(content_pages);
    all_pages
}

fn layout_cover_page(
    cfg: &LayoutConfig,
    meta: &DocumentMeta,
    vault_groups: &[(VaultSummary, Vec<NormalizedItem>)],
    gaps: &GapTracker,
) -> PageCanvas {
    let header_title = if meta.sample_mode {
        "SAMPLE — ARTIFICIAL DATA".to_string()
    } else if meta.preview_mode {
        "LAYOUT PREVIEW — NO SECRETS".to_string()
    } else if let Some(since) = &meta.since_label {
        format!("INCREMENTAL UPDATE (SINCE {since})")
    } else {
        "COLD-STORAGE BACKUP".to_string()
    };
    let mut page = PageCanvas::new(header_title);
    let mut y = cfg.top_y() - 6.0;
    let x = cfg.margin_x;

    page.ops.push(DrawOp::Text {
        x,
        y,
        size: 16.0,
        bold: true,
        text: if meta.sample_mode {
            "1PASSWORD SAMPLE BACKUP".to_string()
        } else if meta.preview_mode {
            "1PASSWORD LAYOUT PREVIEW".to_string()
        } else if meta.since_label.is_some() {
            "1PASSWORD INCREMENTAL UPDATE".to_string()
        } else {
            "1PASSWORD COLD-STORAGE BACKUP".to_string()
        },
    });
    y -= 17.0;
    page.ops.push(DrawOp::Text {
        x,
        y,
        size: 9.0,
        bold: false,
        text: if meta.sample_mode {
            "Artificial data — all item categories".to_string()
        } else if meta.preview_mode {
            "Layout preview — real fields & non-secret values, all secrets redacted".to_string()
        } else if let Some(since) = &meta.since_label {
            format!("Changes since {since} — replaces prior addendums; keep Base + this update")
        } else {
            "Companion to your 1Password Emergency Kit".to_string()
        },
    });
    y -= 10.0;
    page.ops.push(DrawOp::Line {
        x1: x,
        y1: y,
        x2: x + cfg.content_w,
        y2: y,
        width: 1.2,
        gray: 0.0,
    });
    y -= 18.0;

    let mut kv_rows: Vec<(&str, String)> = vec![
        ("Generated:", meta.generated_utc.clone()),
        ("Account:", meta.account_label.clone()),
    ];
    if let Some(since) = &meta.since_label {
        let cutoff = meta.since_cutoff_rfc3339.as_deref().unwrap_or("");
        let mut new_count = 0usize;
        let mut updated_count = 0usize;
        for (_, items) in vault_groups {
            for it in items {
                if !it.created_at.is_empty() && it.created_at.as_str() >= cutoff {
                    new_count += 1;
                } else {
                    updated_count += 1;
                }
            }
        }
        kv_rows.push((
            "Since:",
            format!("{since} ({new_count} new, {updated_count} updated)"),
        ));
    }
    if !meta.excluded_vault_names.is_empty() {
        kv_rows.push(("Excluded:", meta.excluded_vault_names.join(", ")));
    }

    for (k, v) in kv_rows {
        let max_v_chars = cfg.chars_per_line(8.5, cfg.content_w - 85.0);
        let wrapped = wrap_text(&v, max_v_chars);
        for (idx, line) in wrapped.into_iter().enumerate() {
            if idx == 0 {
                page.ops.push(DrawOp::Text {
                    x,
                    y,
                    size: 8.5,
                    bold: true,
                    text: k.to_string(),
                });
            }
            page.ops.push(DrawOp::Text {
                x: x + 85.0,
                y,
                size: 8.5,
                bold: false,
                text: line,
            });
            y -= 13.0;
        }
    }

    y -= 12.0;
    page.ops.push(DrawOp::Text {
        x,
        y,
        size: 10.5,
        bold: true,
        text: "VAULTS".to_string(),
    });
    y -= 6.0;
    page.ops.push(DrawOp::Line {
        x1: x,
        y1: y,
        x2: x + cfg.content_w,
        y2: y,
        width: 0.6,
        gray: 0.4,
    });
    y -= 14.0;

    let mut lines_used_y = y;
    for (vault, items) in vault_groups {
        if meta.since_label.is_some() && items.is_empty() {
            continue;
        }
        page.ops.push(DrawOp::Text {
            x,
            y: lines_used_y,
            size: 8.5,
            bold: false,
            text: format!("- {} ({} items)", vault.name, items.len()),
        });
        lines_used_y -= 12.5;
        if lines_used_y < cfg.bottom_y() + 180.0 {
            break;
        }
    }
    y = lines_used_y;

    y -= 12.0;
    page.ops.push(DrawOp::Text {
        x,
        y,
        size: 10.5,
        bold: true,
        text: "NOT INCLUDED IN THIS PRINTOUT".to_string(),
    });
    y -= 6.0;
    page.ops.push(DrawOp::Line {
        x1: x,
        y1: y,
        x2: x + cfg.content_w,
        y2: y,
        width: 0.6,
        gray: 0.4,
    });
    y -= 14.0;

    let mut warn_lines = Vec::new();
    if !gaps.failed_items.is_empty() {
        warn_lines.push(format!(
            "- Export errors ({} item{}): 1Password CLI failed to read these items (check in 1Password app):",
            gaps.failed_items.len(),
            if gaps.failed_items.len() == 1 { "" } else { "s" }
        ));
        for fi in gaps.failed_items.iter().take(10) {
            warn_lines.push(format!(
                "    * {} / {} ({})",
                fi.vault_name, fi.item_title, fi.detail
            ));
        }
    }
    if !gaps.unexportable_passkeys.is_empty() {
        warn_lines.push(format!(
            "- Passkeys ({} item{}): private keys cannot be exported by 1Password CLI.",
            gaps.unexportable_passkeys.len(),
            if gaps.unexportable_passkeys.len() == 1 {
                ""
            } else {
                "s"
            }
        ));
        for pk in gaps.unexportable_passkeys.iter().take(6) {
            warn_lines.push(format!(
                "    * {} / {} ({})",
                pk.vault_name, pk.item_title, pk.detail
            ));
        }
    }
    if !gaps.attachment_metadata_only.is_empty() {
        warn_lines.push(format!(
            "- Attachments ({} file{}): binary contents omitted (SHA-256 verifies a file, does not recover it).",
            gaps.attachment_metadata_only.len(),
            if gaps.attachment_metadata_only.len() == 1 { "" } else { "s" }
        ));
        for att in gaps.attachment_metadata_only.iter().take(6) {
            warn_lines.push(format!(
                "    * {} / {} — {}",
                att.vault_name, att.item_title, att.detail
            ));
        }
    }
    if !gaps.unknown_categories.is_empty() || !gaps.unknown_field_types.is_empty() {
        let mut parts = Vec::new();
        if !gaps.unknown_categories.is_empty() {
            parts.push(format!(
                "categories: {}",
                gaps.unknown_categories.join(", ")
            ));
        }
        if !gaps.unknown_field_types.is_empty() {
            parts.push(format!("fields: {}", gaps.unknown_field_types.join(", ")));
        }
        warn_lines.push(format!(
            "- Unrecognized templates (printed as raw fields): {}.",
            parts.join("; ")
        ));
    }
    if !meta.include_archive {
        warn_lines.push("- Archived items: excluded.".to_string());
    }
    warn_lines.push("- Password history: current item versions only.".to_string());

    let max_chars = cfg.chars_per_line(8.0, cfg.content_w);
    for w in warn_lines {
        for line in wrap_text(&w, max_chars) {
            if y < cfg.bottom_y() + 120.0 {
                break;
            }
            page.ops.push(DrawOp::Text {
                x,
                y,
                size: 8.0,
                bold: false,
                text: line,
            });
            y -= 11.5;
        }
    }

    // Recovery instructions box (all text >= 8.0 pt)
    y -= 12.0;
    let box_top = y;
    let instructions = [
        "RECOVERY GUIDE",
        "1. Store sealed in a safe alongside your 1Password Emergency Kit.",
        "2. Restore first: 1Password account, primary email, 2FA, then disk recovery keys.",
        "3. Glyphs: 0 (dotted zero) vs O, 1 (serif) vs l (lowercase L) vs I; ↳ = wrapped line.",
        "4. 2FA: Enter the Base32 seed in a compatible TOTP app (check non-default params).",
        "5. SSH: Omit 01: prefixes, chmod 600, compare ssh-keygen -y -f <key> with public key.",
    ];
    let max_c = cfg.chars_per_line(8.0, cfg.content_w - 16.0);
    let mut wrapped_instr: Vec<(bool, String)> = Vec::new();
    for (i, line) in instructions.iter().enumerate() {
        for wline in wrap_text(line, max_c) {
            wrapped_instr.push((i == 0, wline));
        }
    }
    let box_h = (wrapped_instr.len() as f32) * 12.0 + 14.0;
    if box_top - box_h >= cfg.bottom_y() {
        page.ops.push(DrawOp::RectStroke {
            x,
            y: box_top - box_h,
            w: cfg.content_w,
            h: box_h,
            width: 0.8,
            gray: 0.2,
        });
        let mut iy = box_top - 14.0;
        for (is_bold, wline) in wrapped_instr {
            page.ops.push(DrawOp::Text {
                x: x + 8.0,
                y: iy,
                size: 8.0,
                bold: is_bold,
                text: wline,
            });
            iy -= 12.0;
        }

        // Next incremental update command below the Recovery Guide box.
        if let Some(cmd) = &meta.next_update_cmd {
            let cmd_y = box_top - box_h - 18.0;
            if cmd_y >= cfg.bottom_y() + 14.0 {
                let heading = if meta.since_label.is_some() {
                    "To replace this addendum later (cumulative from base):"
                } else {
                    "Next incremental update:"
                };
                page.ops.push(DrawOp::Text {
                    x,
                    y: cmd_y,
                    size: 8.0,
                    bold: false,
                    text: heading.to_string(),
                });
                let mut cy = cmd_y - 11.5;
                for wline in wrap_text(cmd, cfg.chars_per_line(8.0, cfg.content_w)) {
                    if cy < cfg.bottom_y() {
                        break;
                    }
                    page.ops.push(DrawOp::Text {
                        x,
                        y: cy,
                        size: 8.0,
                        bold: true,
                        text: wline,
                    });
                    cy -= 11.5;
                }
            }
        }
    }

    page
}

fn layout_toc_pages(
    cfg: &LayoutConfig,
    entries: &[TocEntry],
    content_start_page: usize,
) -> Vec<PageCanvas> {
    let mut pages = Vec::new();
    let mut page = PageCanvas::new("TABLE OF CONTENTS");
    let mut y = cfg.top_y();
    let x = cfg.margin_x;

    page.ops.push(DrawOp::Text {
        x,
        y,
        size: 13.0,
        bold: true,
        text: "TABLE OF CONTENTS".to_string(),
    });
    y -= 18.0;

    let mut current_vault = String::new();
    let total_chars = cfg.chars_per_line(8.0, cfg.content_w);
    let max_page = entries
        .iter()
        .map(|e| content_start_page + e.rel_page - 1)
        .max()
        .unwrap_or(1);
    let page_width = max_page.to_string().len().max(2);

    for entry in entries {
        if entry.vault_name != current_vault {
            if y < cfg.bottom_y() + 28.0 {
                pages.push(page);
                page = PageCanvas::new("TABLE OF CONTENTS (continued)");
                y = cfg.top_y();
            }
            if !current_vault.is_empty() {
                y -= 6.0;
            }
            current_vault = entry.vault_name.clone();
            page.ops.push(DrawOp::Text {
                x,
                y,
                size: 9.0,
                bold: true,
                text: current_vault.clone(),
            });
            y -= 13.0;
        }

        if y < cfg.bottom_y() + 12.0 {
            pages.push(page);
            page = PageCanvas::new("TABLE OF CONTENTS (continued)");
            y = cfg.top_y();
        }

        let page_num = content_start_page + entry.rel_page - 1;
        let right = format!(
            " [{}] p.{:>width$}",
            entry.category,
            page_num,
            width = page_width
        );
        let max_title = total_chars.saturating_sub(right.len() + 3);
        let title_trunc = truncate_chars(&entry.item_title, max_title);
        let dots_count = total_chars.saturating_sub(title_trunc.chars().count() + right.len() + 2);
        let line = format!("  {} {}{}", title_trunc, ".".repeat(dots_count), right);

        page.ops.push(DrawOp::Text {
            x,
            y,
            size: 8.0,
            bold: false,
            text: line,
        });
        y -= 11.0;
    }

    pages.push(page);
    pages
}

/// Visual line primitives inside an item.
enum ItemLine {
    Heading(String),
    Kv {
        label: String,
        value: String,
        is_secret: bool,
    },
    Full {
        text: String,
        bold: bool,
    },
    SeedRow {
        left_num: String,
        left_word: String,
        right_num: String,
        right_word: String,
    },
    Warning(String),
    Spacer(f32),
}

impl Drop for ItemLine {
    fn drop(&mut self) {
        match self {
            ItemLine::Kv { value, .. } => value.zeroize(),
            ItemLine::Full { text, .. } => text.zeroize(),
            ItemLine::SeedRow {
                left_word,
                right_word,
                ..
            } => {
                left_word.zeroize();
                right_word.zeroize();
            }
            _ => {}
        }
    }
}

impl ItemLine {
    fn height(&self) -> f32 {
        match self {
            ItemLine::Heading(_) => 14.0,
            ItemLine::Kv {
                is_secret: true, ..
            } => 12.0,
            ItemLine::Kv {
                is_secret: false, ..
            } => 11.0,
            ItemLine::Full { .. } => 11.0,
            ItemLine::SeedRow { .. } => 12.0,
            ItemLine::Warning(_) => 22.0,
            ItemLine::Spacer(h) => *h,
        }
    }
}

/// Logical block of lines that should stay together on one page if possible (V7).
struct ItemBlock {
    lines: Vec<ItemLine>,
    atomic: bool,
}

impl ItemBlock {
    fn height(&self) -> f32 {
        self.lines.iter().map(ItemLine::height).sum()
    }
}

fn build_item_blocks(cfg: &LayoutConfig, item: &NormalizedItem) -> Vec<ItemBlock> {
    let mut blocks = Vec::new();
    let label_col_w = 142.0;
    let plain_val_chars = cfg.chars_per_line(8.0, cfg.content_w - label_col_w - 6.0);
    let secret_val_chars = cfg.chars_per_line(9.0, cfg.content_w - label_col_w - 6.0);
    let full_chars = cfg.chars_per_line(8.0, cfg.content_w - 8.0);
    let max_lbl = 27usize;

    // URLs
    let multi_urls = item.urls.len() > 1;
    for url in &item.urls {
        let lbl = if url.primary && multi_urls {
            format!("primary {}", url.label)
        } else {
            url.label.clone()
        };
        let mut lines = Vec::new();
        push_wrapped_kv(&mut lines, &lbl, &url.href, false, plain_val_chars, max_lbl);
        blocks.push(ItemBlock {
            lines,
            atomic: true,
        });
    }

    // Primary fields
    for f in &item.primary_fields {
        push_normalized_field(
            &mut blocks,
            f,
            plain_val_chars,
            secret_val_chars,
            full_chars,
            max_lbl,
        );
    }

    // Custom sections
    for sec in &item.sections {
        let mut sec_lines = vec![ItemLine::Spacer(4.0), ItemLine::Heading(sec.label.clone())];
        if let Some(first) = sec.fields.first() {
            // Keep section heading attached to at least its first field
            let mut first_blocks = Vec::new();
            push_normalized_field(
                &mut first_blocks,
                first,
                plain_val_chars,
                secret_val_chars,
                full_chars,
                max_lbl,
            );
            if let Some(mut fb) = first_blocks.into_iter().next() {
                sec_lines.append(&mut fb.lines);
                blocks.push(ItemBlock {
                    lines: sec_lines,
                    atomic: fb.atomic,
                });
            } else {
                blocks.push(ItemBlock {
                    lines: sec_lines,
                    atomic: true,
                });
            }
            for f in sec.fields.iter().skip(1) {
                push_normalized_field(
                    &mut blocks,
                    f,
                    plain_val_chars,
                    secret_val_chars,
                    full_chars,
                    max_lbl,
                );
            }
        }
    }

    // Notes (omit redundant "Notes" heading when Secure Note has no other fields)
    if let Some(notes) = &item.notes {
        let has_other_content =
            !item.urls.is_empty() || !item.primary_fields.is_empty() || !item.sections.is_empty();
        if has_other_content {
            blocks.push(ItemBlock {
                lines: vec![
                    ItemLine::Spacer(4.0),
                    ItemLine::Heading("Notes".to_string()),
                ],
                atomic: true,
            });
        }
        let mut note_lines = Vec::new();
        for raw_line in notes.expose().lines() {
            if raw_line.is_empty() {
                note_lines.push(ItemLine::Spacer(6.0));
            } else {
                for w in wrap_text(raw_line, full_chars) {
                    note_lines.push(ItemLine::Full {
                        text: w,
                        bold: false,
                    });
                }
            }
        }
        blocks.push(ItemBlock {
            lines: note_lines,
            atomic: false, // Multi-page Secure Notes may split cleanly across pages
        });
    }

    // Attachments
    if !item.attachments.is_empty() {
        let mut att_lines = Vec::new();
        if item.category != "DOCUMENT" {
            att_lines.push(ItemLine::Spacer(4.0));
            att_lines.push(ItemLine::Heading("Attachments (metadata only)".to_string()));
        }
        for att in &item.attachments {
            let file_desc = format!("{} ({})", att.name, format_byte_size(att.size));
            push_wrapped_kv(
                &mut att_lines,
                "file",
                &file_desc,
                false,
                plain_val_chars,
                max_lbl,
            );
            if let Some(h) = &att.sha256 {
                push_wrapped_kv(&mut att_lines, "sha256", h, false, plain_val_chars, max_lbl);
            }
        }
        blocks.push(ItemBlock {
            lines: att_lines,
            atomic: true,
        });
    }

    blocks
}

fn push_normalized_field(
    blocks: &mut Vec<ItemBlock>,
    f: &NormalizedField,
    plain_val_chars: usize,
    secret_val_chars: usize,
    full_chars: usize,
    max_lbl: usize,
) {
    match &f.kind {
        FieldKind::Plain(s) => {
            let mut lines = Vec::new();
            push_wrapped_kv(&mut lines, &f.label, s, false, plain_val_chars, max_lbl);
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::Concealed(sec) => {
            let mut lines = Vec::new();
            let text = sec.expose();
            push_wrapped_kv(&mut lines, &f.label, text, true, secret_val_chars, max_lbl);
            if let Some(ws_note) = whitespace_ambiguity_note(text) {
                lines.push(ItemLine::Kv {
                    label: String::new(),
                    value: ws_note,
                    is_secret: false,
                });
            }
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::Totp {
            secret_grouped,
            params_note,
            ..
        } => {
            let mut lines = Vec::new();
            push_wrapped_kv(
                &mut lines,
                &f.label,
                secret_grouped.expose(),
                true,
                secret_val_chars,
                max_lbl,
            );
            if let Some(p) = params_note {
                push_wrapped_kv(
                    &mut lines,
                    "",
                    &format!("non-default 2FA: requires app supporting {p}"),
                    false,
                    plain_val_chars,
                    max_lbl,
                );
            }
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::PrivateKey {
            format_label,
            secret,
        } => {
            let mut lines = vec![ItemLine::Heading(format_label.clone())];
            let key_wrap = 76.min(full_chars.saturating_sub(5));
            for (idx, raw_line) in secret.expose().lines().enumerate() {
                let num = idx + 1;
                for (sub_idx, chunk) in wrap_hard(raw_line, key_wrap).into_iter().enumerate() {
                    let prefix = if sub_idx == 0 {
                        format!("{num:02}: ")
                    } else {
                        "  ↳ ".to_string()
                    };
                    lines.push(ItemLine::Full {
                        text: format!("{prefix}{chunk}"),
                        bold: false,
                    });
                }
            }
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::SeedWords(words) => {
            let mut lines = vec![ItemLine::Heading(format!(
                "Recovery Phrase ({} words)",
                words.len()
            ))];
            let half = words.len().div_ceil(2);
            for i in 0..half {
                let left_num = format!("{:02}. ", i + 1);
                let left_word = words[i].expose().to_string();
                let (right_num, right_word) = if i + half < words.len() {
                    (
                        format!("{:02}. ", i + half + 1),
                        words[i + half].expose().to_string(),
                    )
                } else {
                    (String::new(), String::new())
                };
                lines.push(ItemLine::SeedRow {
                    left_num,
                    left_word,
                    right_num,
                    right_word,
                });
            }
            lines.push(ItemLine::Spacer(5.0));
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::Address(addr_lines) => {
            let mut lines = Vec::new();
            for (i, al) in addr_lines.iter().enumerate() {
                let lbl = if i == 0 { f.label.as_str() } else { "" };
                push_wrapped_kv(&mut lines, lbl, al, false, plain_val_chars, max_lbl);
            }
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::Passkey {
            rp_id,
            user_name,
            credential_id,
        } => {
            let mut lines = vec![
                ItemLine::Spacer(3.0),
                ItemLine::Warning(truncate_chars(
                    "! PASSKEY NOT EXPORTABLE — keep recovery codes.",
                    full_chars.saturating_sub(2),
                )),
            ];
            let meta = format!("{rp_id} ({user_name}, id: {credential_id})");
            push_wrapped_kv(&mut lines, &f.label, &meta, false, plain_val_chars, max_lbl);
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
        FieldKind::Reference { resolved } => {
            let mut lines = Vec::new();
            push_wrapped_kv(
                &mut lines,
                &f.label,
                &format!("→ {resolved}"),
                false,
                plain_val_chars,
                max_lbl,
            );
            blocks.push(ItemBlock {
                lines,
                atomic: true,
            });
        }
    }
}

/// Detect leading, trailing, or consecutive spaces in concealed secrets so humans
/// don't silently drop significant whitespace when retyping from paper (F4).
fn whitespace_ambiguity_note(s: &str) -> Option<String> {
    let mut flags = Vec::new();
    if s.starts_with(' ') || s.starts_with('\t') {
        flags.push("leading space");
    }
    if s.ends_with(' ') || s.ends_with('\t') {
        flags.push("trailing space");
    }
    if s.contains("  ") {
        flags.push("multiple consecutive spaces");
    }
    if flags.is_empty() {
        None
    } else {
        Some(format!("(contains {})", flags.join(", ")))
    }
}

fn push_wrapped_kv(
    lines: &mut Vec<ItemLine>,
    label: &str,
    value: &str,
    is_secret: bool,
    val_chars: usize,
    max_lbl: usize,
) {
    let mut first_overall = true;
    for raw_line in value.lines() {
        if raw_line.is_empty() {
            lines.push(ItemLine::Kv {
                label: if first_overall {
                    truncate_chars(label, max_lbl)
                } else {
                    String::new()
                },
                value: String::new(),
                is_secret,
            });
            first_overall = false;
            continue;
        }
        let wrap_limit = val_chars.saturating_sub(2).max(12);
        // For concealed secrets (passwords, keys), hard-wrap exact characters so whitespace is
        // never altered; for prose/metadata, wrap cleanly at word boundaries.
        let chunks = if is_secret {
            wrap_hard(raw_line, wrap_limit)
        } else {
            wrap_text(raw_line, wrap_limit)
        };
        for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
            let display_val = if chunk_idx > 0 {
                format!("↳ {chunk}")
            } else {
                chunk
            };
            lines.push(ItemLine::Kv {
                label: if first_overall {
                    truncate_chars(label, max_lbl)
                } else {
                    String::new()
                },
                value: display_val,
                is_secret,
            });
            first_overall = false;
        }
    }
}

fn layout_vault_sections(
    cfg: &LayoutConfig,
    vault_groups: &[(VaultSummary, Vec<NormalizedItem>)],
    since_cutoff_rfc3339: Option<&str>,
) -> (Vec<PageCanvas>, Vec<TocEntry>) {
    let mut pages: Vec<PageCanvas> = Vec::new();
    let mut toc: Vec<TocEntry> = Vec::new();
    let x = cfg.margin_x;
    let usable_h = cfg.top_y() - cfg.bottom_y();

    for (vault, items) in vault_groups {
        if items.is_empty() {
            continue;
        }
        let mut page = PageCanvas::new(format!("VAULT: {}", vault.name));
        let mut y = cfg.top_y();

        // Vault banner
        page.ops.push(DrawOp::Text {
            x,
            y,
            size: 13.5,
            bold: true,
            text: format!("{} ({} items)", vault.name, items.len()),
        });
        y -= 10.0;
        page.ops.push(DrawOp::Line {
            x1: x,
            y1: y,
            x2: x + cfg.content_w,
            y2: y,
            width: 1.2,
            gray: 0.0,
        });
        y -= 18.0;

        for item in items {
            let item_blocks = build_item_blocks(cfg, item);
            let has_tags = !item.tags.is_empty();
            let header_h = if has_tags { 24.0 } else { 15.0 };
            let body_h: f32 = item_blocks.iter().map(ItemBlock::height).sum();
            let total_item_h = header_h + body_h + 14.0;

            // Atomic item rule: if the whole item fits on one page, don't split it across a break.
            let fits_single_page = total_item_h <= usable_h;
            if (fits_single_page && y - total_item_h < cfg.bottom_y())
                || (!fits_single_page && y - header_h - 32.0 < cfg.bottom_y())
            {
                pages.push(page);
                page = PageCanvas::new(format!("VAULT: {}", vault.name));
                y = cfg.top_y();
            }

            page.record_item_title(&item.title);
            let rel_page = pages.len() + 1;
            toc.push(TocEntry {
                vault_name: vault.name.clone(),
                item_title: item.title.clone(),
                category: item.category_display.clone(),
                rel_page,
            });

            // Item header bar (one heavier rule above item, no rule below title — V5)
            page.ops.push(DrawOp::Line {
                x1: x,
                y1: y + 11.0,
                x2: x + cfg.content_w,
                y2: y + 11.0,
                width: 0.75,
                gray: 0.25,
            });

            let badge = match since_cutoff_rfc3339 {
                Some(cutoff)
                    if !item.created_at.is_empty() && item.created_at.as_str() >= cutoff =>
                {
                    format!("[NEW · {}]", item.category_display)
                }
                Some(_) => format!("[UPDATED · {}]", item.category_display),
                None => format!("[{}]", item.category_display),
            };
            let badge_size = 8.5;
            let badge_w = (badge.chars().count() as f32) * badge_size * cfg.char_ratio;
            let title_max_chars =
                cfg.chars_per_line(10.0, (cfg.content_w - badge_w - 10.0).max(80.0));
            page.ops.push(DrawOp::Text {
                x,
                y,
                size: 10.0,
                bold: true,
                text: truncate_chars(&item.title, title_max_chars),
            });
            page.ops.push(DrawOp::Text {
                x: x + cfg.content_w - badge_w,
                y: y + 0.5,
                size: badge_size,
                bold: true,
                text: badge,
            });

            if has_tags {
                y -= 11.0;
                let tags_str = format!("tags: {}", item.tags.join(", "));
                page.ops.push(DrawOp::Text {
                    x,
                    y,
                    size: 8.0,
                    bold: false,
                    text: truncate_chars(&tags_str, cfg.chars_per_line(8.0, cfg.content_w)),
                });
            }
            y -= 14.0;

            // Render blocks (keeping atomic blocks together across page breaks — V7)
            for block in item_blocks {
                let bh = block.height();
                if block.atomic && bh <= usable_h && y - bh < cfg.bottom_y() {
                    pages.push(page);
                    page = PageCanvas::new(format!("VAULT: {}", vault.name));
                    page.record_item_title(&item.title);
                    y = cfg.top_y();
                    page.ops.push(DrawOp::Text {
                        x,
                        y,
                        size: 8.5,
                        bold: true,
                        text: format!("[{} — continued ({})]", item.title, vault.name),
                    });
                    y -= 14.0;
                }

                for mut line in block.lines {
                    let h = line.height();
                    if y - h < cfg.bottom_y() {
                        pages.push(page);
                        page = PageCanvas::new(format!("VAULT: {}", vault.name));
                        page.record_item_title(&item.title);
                        y = cfg.top_y();
                        page.ops.push(DrawOp::Text {
                            x,
                            y,
                            size: 8.5,
                            bold: true,
                            text: format!("[{} — continued ({})]", item.title, vault.name),
                        });
                        y -= 14.0;
                    }

                    match &mut line {
                        ItemLine::Heading(text) => {
                            page.ops.push(DrawOp::Text {
                                x: x + 4.0,
                                y,
                                size: 8.5,
                                bold: true,
                                text: std::mem::take(text),
                            });
                        }
                        ItemLine::Kv {
                            label,
                            value,
                            is_secret,
                        } => {
                            if !label.is_empty() {
                                page.ops.push(DrawOp::Text {
                                    x: x + 4.0,
                                    y,
                                    size: 8.0,
                                    bold: false,
                                    text: format!("{label}:"),
                                });
                            }
                            page.ops.push(DrawOp::Text {
                                x: x + 144.0,
                                y,
                                size: if *is_secret { 9.0 } else { 8.0 },
                                bold: *is_secret,
                                text: std::mem::take(value),
                            });
                        }
                        ItemLine::Full { text, bold } => {
                            page.ops.push(DrawOp::Text {
                                x: x + 4.0,
                                y,
                                size: 8.0,
                                bold: *bold,
                                text: std::mem::take(text),
                            });
                        }
                        ItemLine::SeedRow {
                            left_num,
                            left_word,
                            right_num,
                            right_word,
                        } => {
                            let num_w = 4.0 * 8.0 * cfg.char_ratio;
                            page.ops.push(DrawOp::Text {
                                x: x + 12.0,
                                y,
                                size: 8.0,
                                bold: false,
                                text: std::mem::take(left_num),
                            });
                            page.ops.push(DrawOp::Text {
                                x: x + 12.0 + num_w,
                                y,
                                size: 9.0,
                                bold: true,
                                text: std::mem::take(left_word),
                            });
                            if !right_num.is_empty() {
                                let rx = x + 190.0;
                                page.ops.push(DrawOp::Text {
                                    x: rx,
                                    y,
                                    size: 8.0,
                                    bold: false,
                                    text: std::mem::take(right_num),
                                });
                                page.ops.push(DrawOp::Text {
                                    x: rx + num_w,
                                    y,
                                    size: 9.0,
                                    bold: true,
                                    text: std::mem::take(right_word),
                                });
                            }
                        }
                        ItemLine::Warning(text) => {
                            // Drawn strictly within [y - 9.0 .. y + 7.0], well below previous baseline (V1).
                            page.ops.push(DrawOp::RectStroke {
                                x: x + 2.0,
                                y: y - 9.0,
                                w: cfg.content_w - 4.0,
                                h: 16.0,
                                width: 0.7,
                                gray: 0.15,
                            });
                            page.ops.push(DrawOp::Text {
                                x: x + 7.0,
                                y: y - 4.0,
                                size: 8.0,
                                bold: true,
                                text: std::mem::take(text),
                            });
                        }
                        ItemLine::Spacer(_) => {}
                    }
                    y -= h;
                }
            }

            y -= 14.0;
        }

        pages.push(page);
    }

    (pages, toc)
}

/// Serialize all laid-out `PageCanvas`es into a self-contained PDF 1.7 byte buffer
/// with embedded IBM Plex Mono Regular & Bold TrueType fonts (CIDFontType2 + ToUnicode).
fn serialize_pdf(
    cfg: &LayoutConfig,
    meta: &DocumentMeta,
    pages: &[PageCanvas],
    total_pages: usize,
) -> Result<Vec<u8>, String> {
    let regular_face = Face::parse(FONT_REGULAR_BYTES, 0)
        .map_err(|e| format!("Failed to parse regular font: {e}"))?;
    let bold_face =
        Face::parse(FONT_BOLD_BYTES, 0).map_err(|e| format!("Failed to parse bold font: {e}"))?;

    let mut regular_gids: BTreeMap<u16, char> = BTreeMap::new();
    let mut bold_gids: BTreeMap<u16, char> = BTreeMap::new();

    let mut pdf = Pdf::new();
    let mut next_id = 1i32;
    let mut alloc = || {
        let r = Ref::new(next_id);
        next_id += 1;
        r
    };

    let catalog_id = alloc();
    let page_tree_id = alloc();
    let regular_font_id = alloc();
    let bold_font_id = alloc();

    let side_pairs: Vec<(Option<usize>, Option<usize>)> = if cfg.booklet {
        booklet_side_pairs(pages.len())
    } else if cfg.two_up {
        (0..pages.len().div_ceil(2))
            .map(|s| {
                let l = s * 2;
                let r = l + 1;
                (Some(l), (r < pages.len()).then_some(r))
            })
            .collect()
    } else {
        (0..pages.len()).map(|i| (Some(i), None)).collect()
    };

    let mut page_ids = Vec::with_capacity(side_pairs.len());
    let mut content_ids = Vec::with_capacity(side_pairs.len());
    for _ in 0..side_pairs.len() {
        page_ids.push(alloc());
        content_ids.push(alloc());
    }

    for (sheet_idx, &(left_opt, right_opt)) in side_pairs.iter().enumerate() {
        let mut content = Content::new();

        if cfg.two_up {
            // Keep physical MediaBox in Portrait (e.g. 595.28 x 841.89 for A4) so AirPrint,
            // CUPS, and USB printers never clip landscape content on portrait-fed paper.
            // Rotate the 2-up landscape drawing 90° CCW into the portrait MediaBox and set
            // PDF `/Rotate 90` so viewers display it upright in landscape.
            content.save_state();
            content.transform([0.0, 1.0, -1.0, 0.0, cfg.page_w, 0.0]);

            let half_w = cfg.sheet_w / 2.0;
            let scale = (half_w / cfg.page_w).min(cfg.sheet_h / cfg.page_h);
            let scaled_w = cfg.page_w * scale;
            let scaled_h = cfg.page_h * scale;
            let pad_x = (half_w - scaled_w) / 2.0;
            let pad_y = (cfg.sheet_h - scaled_h) / 2.0;

            // Subtle vertical center fold/cut hairline.
            content.set_stroke_gray(0.8);
            content.set_line_width(0.35);
            content.move_to(half_w, 12.0 * MM_TO_PT);
            content.line_to(half_w, cfg.sheet_h - 12.0 * MM_TO_PT);
            content.stroke();

            if let Some(left_idx) = left_opt {
                content.save_state();
                content.transform([scale, 0.0, 0.0, scale, pad_x, pad_y]);
                render_logical_page_into_content(
                    &mut content,
                    cfg,
                    meta,
                    &pages[left_idx],
                    left_idx + 1,
                    total_pages,
                    &regular_face,
                    &bold_face,
                    &mut regular_gids,
                    &mut bold_gids,
                );
                content.restore_state();
            }

            if let Some(right_idx) = right_opt {
                content.save_state();
                content.transform([scale, 0.0, 0.0, scale, half_w + pad_x, pad_y]);
                render_logical_page_into_content(
                    &mut content,
                    cfg,
                    meta,
                    &pages[right_idx],
                    right_idx + 1,
                    total_pages,
                    &regular_face,
                    &bold_face,
                    &mut regular_gids,
                    &mut bold_gids,
                );
                content.restore_state();
            }

            content.restore_state();
        } else if let Some(idx) = left_opt {
            render_logical_page_into_content(
                &mut content,
                cfg,
                meta,
                &pages[idx],
                idx + 1,
                total_pages,
                &regular_face,
                &bold_face,
                &mut regular_gids,
                &mut bold_gids,
            );
        }

        let mut raw_content = content.finish();
        let compressed = zlib_compress(&raw_content)?;
        raw_content.zeroize();
        pdf.stream(content_ids[sheet_idx], &compressed)
            .filter(pdf_writer::Filter::FlateDecode);

        let mut page_obj = pdf.page(page_ids[sheet_idx]);
        page_obj.parent(page_tree_id);
        // Always emit Portrait MediaBox (matches physical paper feed); set /Rotate 90 for 2-up.
        page_obj.media_box(Rect::new(0.0, 0.0, cfg.page_w, cfg.page_h));
        if cfg.two_up {
            page_obj.rotate(90);
        }
        page_obj.contents(content_ids[sheet_idx]);
        let mut resources = page_obj.resources();
        let mut fonts = resources.fonts();
        fonts.pair(Name(b"F1"), regular_font_id);
        fonts.pair(Name(b"F2"), bold_font_id);
    }

    embed_ttf_font(
        &mut pdf,
        &mut alloc,
        regular_font_id,
        "IBMPlexMono-Regular",
        FONT_REGULAR_BYTES,
        &regular_face,
        &regular_gids,
    )?;
    embed_ttf_font(
        &mut pdf,
        &mut alloc,
        bold_font_id,
        "IBMPlexMono-Bold",
        FONT_BOLD_BYTES,
        &bold_face,
        &bold_gids,
    )?;

    pdf.pages(page_tree_id)
        .kids(page_ids.iter().copied())
        .count(page_ids.len() as i32);
    pdf.catalog(catalog_id).pages(page_tree_id);

    Ok(pdf.finish())
}

#[allow(clippy::too_many_arguments)]
fn render_logical_page_into_content(
    content: &mut Content,
    cfg: &LayoutConfig,
    meta: &DocumentMeta,
    canvas: &PageCanvas,
    page_num: usize,
    total_pages: usize,
    regular_face: &Face<'_>,
    bold_face: &Face<'_>,
    regular_gids: &mut BTreeMap<u16, char>,
    bold_gids: &mut BTreeMap<u16, char>,
) {
    // Running header (8.0 pt minimum — V2; dictionary letter on right)
    draw_text_op(
        content,
        regular_face,
        regular_gids,
        "F1",
        cfg.margin_x,
        cfg.page_h - cfg.margin_top + 4.0,
        8.0,
        &canvas.header_left,
    );
    if !canvas.header_right.is_empty() {
        let hr_size = 9.0;
        let hr_w = (canvas.header_right.chars().count() as f32) * hr_size * cfg.char_ratio;
        draw_text_op(
            content,
            bold_face,
            bold_gids,
            "F2",
            cfg.page_w - cfg.margin_x - hr_w,
            cfg.page_h - cfg.margin_top + 4.0,
            hr_size,
            &canvas.header_right,
        );
    }
    content.set_stroke_gray(0.6);
    content.set_line_width(0.4);
    content.move_to(cfg.margin_x, cfg.page_h - cfg.margin_top);
    content.line_to(cfg.page_w - cfg.margin_x, cfg.page_h - cfg.margin_top);
    content.stroke();

    // Running footer (8.0 pt minimum — V2)
    content.set_stroke_gray(0.6);
    content.set_line_width(0.4);
    content.move_to(cfg.margin_x, cfg.margin_bottom + 8.0);
    content.line_to(cfg.page_w - cfg.margin_x, cfg.margin_bottom + 8.0);
    content.stroke();

    let footer_left = if meta.sample_mode {
        "SAMPLE — ARTIFICIAL DATA"
    } else if meta.preview_mode {
        "LAYOUT PREVIEW — NO SECRETS"
    } else {
        "COLD STORAGE — CONFIDENTIAL"
    };
    draw_text_op(
        content,
        regular_face,
        regular_gids,
        "F1",
        cfg.margin_x,
        cfg.margin_bottom - 3.0,
        8.0,
        footer_left,
    );
    let footer_right = format!("Page {page_num} / {total_pages}");
    let fr_w = (footer_right.chars().count() as f32) * 8.0 * cfg.char_ratio;
    draw_text_op(
        content,
        regular_face,
        regular_gids,
        "F1",
        cfg.page_w - cfg.margin_x - fr_w,
        cfg.margin_bottom - 3.0,
        8.0,
        &footer_right,
    );

    // Body draw ops
    content.set_fill_gray(0.0);
    for op in &canvas.ops {
        match op {
            DrawOp::Text {
                x,
                y,
                size,
                bold,
                text,
            } => {
                if *bold {
                    draw_text_op(content, bold_face, bold_gids, "F2", *x, *y, *size, text);
                } else {
                    draw_text_op(
                        content,
                        regular_face,
                        regular_gids,
                        "F1",
                        *x,
                        *y,
                        *size,
                        text,
                    );
                }
            }
            DrawOp::Line {
                x1,
                y1,
                x2,
                y2,
                width,
                gray,
            } => {
                content.set_stroke_gray(*gray);
                content.set_line_width(*width);
                content.move_to(*x1, *y1);
                content.line_to(*x2, *y2);
                content.stroke();
            }
            DrawOp::RectStroke {
                x,
                y,
                w,
                h,
                width,
                gray,
            } => {
                content.set_stroke_gray(*gray);
                content.set_line_width(*width);
                content.rect(*x, *y, *w, *h);
                content.stroke();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text_op(
    content: &mut Content,
    face: &Face<'_>,
    used_gids: &mut BTreeMap<u16, char>,
    font_name: &str,
    x: f32,
    y: f32,
    size: f32,
    text: &str,
) {
    if text.is_empty() {
        return;
    }
    let fallback_gid = face.glyph_index('?').map(|g| g.0).unwrap_or(0);
    let mut encoded = Vec::with_capacity(text.len() * 2);
    for ch in text.chars() {
        let gid = face.glyph_index(ch).map(|g| g.0).unwrap_or(fallback_gid);
        used_gids.entry(gid).or_insert(ch);
        encoded.extend_from_slice(&gid.to_be_bytes());
    }

    content.begin_text();
    content.set_fill_gray(0.0);
    content.set_font(Name(font_name.as_bytes()), size);
    content.next_line(x, y);
    content.show(Str(&encoded));
    content.end_text();
    encoded.zeroize();
}

fn embed_ttf_font(
    pdf: &mut Pdf,
    alloc: &mut impl FnMut() -> Ref,
    type0_id: Ref,
    base_name: &str,
    ttf_bytes: &[u8],
    face: &Face<'_>,
    used_gids: &BTreeMap<u16, char>,
) -> Result<(), String> {
    let cid_id = alloc();
    let descriptor_id = alloc();
    let font_stream_id = alloc();
    let cmap_id = alloc();

    let upem = face.units_per_em() as f32;
    let scale = 1000.0 / upem;
    let bbox = face.global_bounding_box();
    let ascent = (face.ascender() as f32) * scale;
    let descent = (face.descender() as f32) * scale;
    let cap_height = (face.capital_height().unwrap_or(face.ascender()) as f32) * scale;

    let mut type0 = pdf.type0_font(type0_id);
    type0.base_font(Name(base_name.as_bytes()));
    type0.encoding_predefined(Name(b"Identity-H"));
    type0.descendant_font(cid_id);
    type0.to_unicode(cmap_id);
    type0.finish();

    let mut cid = pdf.cid_font(cid_id);
    cid.subtype(CidFontType::Type2);
    cid.base_font(Name(base_name.as_bytes()));
    cid.system_info(SystemInfo {
        registry: Str(b"Adobe"),
        ordering: Str(b"Identity"),
        supplement: 0,
    });
    cid.font_descriptor(descriptor_id);
    cid.default_width(600.0);
    cid.cid_to_gid_map_predefined(Name(b"Identity"));
    cid.finish();

    let mut desc = pdf.font_descriptor(descriptor_id);
    desc.name(Name(base_name.as_bytes()));
    desc.flags(FontFlags::FIXED_PITCH | FontFlags::SYMBOLIC);
    desc.bbox(Rect::new(
        (bbox.x_min as f32) * scale,
        (bbox.y_min as f32) * scale,
        (bbox.x_max as f32) * scale,
        (bbox.y_max as f32) * scale,
    ));
    desc.italic_angle(0.0);
    desc.ascent(ascent);
    desc.descent(descent);
    desc.cap_height(cap_height);
    desc.stem_v(80.0);
    desc.font_file2(font_stream_id);
    desc.finish();

    let compressed_ttf = zlib_compress(ttf_bytes)?;
    pdf.stream(font_stream_id, &compressed_ttf)
        .filter(pdf_writer::Filter::FlateDecode);

    let mut cmap = UnicodeCmap::new(
        Name(b"Adobe-Identity-UCS"),
        SystemInfo {
            registry: Str(b"Adobe"),
            ordering: Str(b"UCS"),
            supplement: 0,
        },
    );
    for (&gid, &ch) in used_gids {
        cmap.pair(gid, ch);
    }
    let cmap_bytes = cmap.finish();
    let compressed_cmap = zlib_compress(&cmap_bytes)?;
    pdf.stream(cmap_id, &compressed_cmap)
        .filter(pdf_writer::Filter::FlateDecode);

    Ok(())
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| format!("zlib write error: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("zlib finish error: {e}"))
}

/// Word-aware wrapping for prose, metadata, and parameter strings:
/// breaks at spaces (or after commas) whenever possible, falling back to
/// hard character breaks only for single unbroken tokens longer than `max_chars`.
fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 || text.chars().count() <= max_chars {
        return vec![text.to_string()];
    }

    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut start = 0usize;

    while start < chars.len() {
        let remaining = chars.len() - start;
        if remaining <= max_chars {
            out.push(chars[start..].iter().collect());
            break;
        }

        let end = start + max_chars;
        // Prefer breaking at the last space within [start..=end]
        let mut break_at = None;
        for i in (start + 1..=end).rev() {
            if chars[i] == ' ' {
                break_at = Some((i, true));
                break;
            }
            if chars[i - 1] == ',' || chars[i - 1] == ';' {
                break_at = Some((i, false));
                break;
            }
        }

        match break_at {
            Some((pos, skip_space)) => {
                out.push(chars[start..pos].iter().collect());
                start = if skip_space { pos + 1 } else { pos };
            }
            None => {
                out.push(chars[start..end].iter().collect());
                start = end;
            }
        }
    }

    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Hard character-exact wrapping for secrets and PEM keys (never alters spaces).
fn wrap_hard(text: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 {
        return vec![text.to_string()];
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut count = 0usize;

    for ch in text.chars() {
        current.push(ch);
        count += 1;
        if count >= max_chars {
            out.push(std::mem::take(&mut current));
            count = 0;
        }
    }
    if !current.is_empty() || out.is_empty() {
        out.push(current);
    }
    out
}

fn format_byte_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        text.to_string()
    } else if max_chars > 3 {
        let prefix: String = chars[..max_chars - 3].iter().collect();
        format!("{prefix}...")
    } else {
        chars[..max_chars].iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter;
    use crate::op_client::OpProvider;
    use crate::sample::SampleOpProvider;
    use crate::schema::normalize::normalize_item;

    /// Geometry-level invariant test (V1):
    /// Verify that across every page of the full all-category sample document,
    /// no two text boxes overlap and no stroked border intersects outside text.
    #[test]
    fn sample_layout_has_zero_text_or_box_overlaps() {
        let provider = SampleOpProvider;
        let vaults = provider.list_vaults(None).unwrap();
        let mut summaries = Vec::new();
        for v in &vaults {
            summaries.extend(provider.list_items(&v.id, None, false, &[]).unwrap());
        }
        let ref_lookup = filter::build_reference_lookup(&summaries);
        let mut gaps = GapTracker::default();
        let mut items = Vec::new();
        provider
            .stream_items(&summaries, None, &mut |raw| {
                items.push(normalize_item(raw, &ref_lookup, &mut gaps));
                Ok(())
            })
            .unwrap();
        let groups = filter::group_and_sort_items(&vaults, items);

        for two_up in [false, true] {
            let cfg = LayoutConfig::new(PaperSize::A4, two_up, false);
            let meta = DocumentMeta {
                generated_utc: "2026-12-26 20:00:00 UTC".to_string(),
                account_label: "sample@example.org".to_string(),
                include_archive: false,
                excluded_vault_names: vec![],
                since_label: None,
                since_cutoff_rfc3339: None,
                next_update_cmd: Some("op-paper --since 2026-12-26".to_string()),
                paper: PaperSize::A4,
                two_up,
                duplex: false,
                booklet: false,
                preview_mode: false,
                sample_mode: true,
            };

            let pages = build_all_pages(&cfg, &meta, &groups, &gaps);
            assert!(pages.len() >= 6);

            for (p_idx, page) in pages.iter().enumerate() {
                let mut text_boxes: Vec<(f32, f32, f32, f32, &str)> = Vec::new();
                let mut rect_boxes: Vec<(f32, f32, f32, f32)> = Vec::new();

                for op in &page.ops {
                    match op {
                        DrawOp::Text {
                            x, y, size, text, ..
                        } => {
                            assert!(
                                *size >= 8.0,
                                "two_up={} page {} has font size {} < 8.0 pt: {:?}",
                                two_up,
                                p_idx + 1,
                                size,
                                text
                            );
                            let w = (text.chars().count() as f32) * size * cfg.char_ratio;
                            let y_min = y - size * 0.22;
                            let y_max = y + size * 0.78;
                            text_boxes.push((*x, y_min, x + w, y_max, text.as_str()));
                        }
                        DrawOp::RectStroke { x, y, w, h, .. } => {
                            rect_boxes.push((*x, *y, x + w, y + h));
                        }
                        DrawOp::Line { .. } => {}
                    }
                }

                // No two text boxes may overlap.
                for i in 0..text_boxes.len() {
                    for j in (i + 1)..text_boxes.len() {
                        let a = text_boxes[i];
                        let b = text_boxes[j];
                        let overlap_x = a.0 < b.2 && b.0 < a.2;
                        let overlap_y = a.1 < b.3 && b.1 < a.3;
                        assert!(
                            !(overlap_x && overlap_y),
                            "two_up={} Page {} text overlap between {:?} and {:?}",
                            two_up,
                            p_idx + 1,
                            a.4,
                            b.4
                        );
                    }
                }

                // Any text box must be either strictly inside a RectStroke (callout) or strictly outside it.
                for r in &rect_boxes {
                    for t in &text_boxes {
                        let strictly_inside = t.0 >= r.0 && t.2 <= r.2 && t.1 >= r.1 && t.3 <= r.3;
                        let strictly_outside = t.2 <= r.0 || t.0 >= r.2 || t.3 <= r.1 || t.1 >= r.3;
                        assert!(
                            strictly_inside || strictly_outside,
                            "two_up={} Page {} RectStroke {:?} intersects text {:?}",
                            two_up,
                            p_idx + 1,
                            r,
                            t.4
                        );
                    }
                }
            }
        }
    }
}
