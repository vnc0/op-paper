use crate::op_client::VaultSummary;
use crate::schema::gaps::GapTracker;
use crate::schema::normalize::{FieldKind, NormalizedItem};
use crate::security::locked_mem;
use sha2::{Digest, Sha256};

/// Compute a deterministic SHA-256 digest over the canonical normalized vault payload
/// (excluding generation timestamp) so users can verify backup completeness and detect changes.
pub fn compute_payload_hash(vault_groups: &[(VaultSummary, Vec<NormalizedItem>)]) -> String {
    let mut hasher = Sha256::new();
    for (vault, items) in vault_groups {
        hasher.update(b"VAULT:");
        hasher.update(vault.id.as_bytes());
        hasher.update(b"\n");
        for item in items {
            hasher.update(b"ITEM:");
            hasher.update(item.id.as_bytes());
            hasher.update(b"|");
            hasher.update(item.category.as_bytes());
            hasher.update(b"|");
            hasher.update(item.title.as_bytes());
            hasher.update(b"\n");

            for url in &item.urls {
                hasher.update(b"U:");
                hasher.update(url.href.as_bytes());
                hasher.update(b"\n");
            }
            for f in &item.primary_fields {
                hash_field(&mut hasher, &f.label, &f.kind);
            }
            for sec in &item.sections {
                hasher.update(b"S:");
                hasher.update(sec.label.as_bytes());
                hasher.update(b"\n");
                for f in &sec.fields {
                    hash_field(&mut hasher, &f.label, &f.kind);
                }
            }
            if let Some(notes) = &item.notes {
                hasher.update(b"N:");
                hasher.update(notes.as_bytes());
                hasher.update(b"\n");
            }
            for att in &item.attachments {
                hasher.update(b"A:");
                hasher.update(att.name.as_bytes());
                hasher.update(b":");
                hasher.update(att.size.to_string().as_bytes());
                if let Some(h) = &att.sha256 {
                    hasher.update(b":");
                    hasher.update(h.as_bytes());
                }
                hasher.update(b"\n");
            }
        }
    }
    let digest = hasher.finalize();
    crate::op_client::cli::hex_encode(&digest)
}

fn hash_field(hasher: &mut Sha256, label: &str, kind: &FieldKind) {
    hasher.update(b"F:");
    hasher.update(label.as_bytes());
    hasher.update(b"=");
    match kind {
        FieldKind::Plain(s) => hasher.update(s.as_bytes()),
        FieldKind::Concealed(sec) => hasher.update(sec.as_bytes()),
        FieldKind::Totp { uri, .. } => hasher.update(uri.as_bytes()),
        FieldKind::PrivateKey { secret, .. } => hasher.update(secret.as_bytes()),
        FieldKind::SeedWords(words) => {
            for w in words {
                hasher.update(w.as_bytes());
                hasher.update(b" ");
            }
        }
        FieldKind::Address(lines) => {
            for l in lines {
                hasher.update(l.as_bytes());
                hasher.update(b",");
            }
        }
        FieldKind::Passkey {
            rp_id,
            user_name,
            credential_id,
        } => {
            hasher.update(rp_id.as_bytes());
            hasher.update(b":");
            hasher.update(user_name.as_bytes());
            hasher.update(b":");
            hasher.update(credential_id.as_bytes());
        }
        FieldKind::Reference { resolved } => hasher.update(resolved.as_bytes()),
    }
    hasher.update(b"\n");
}

/// Non-secret validation summary emitted to `stderr` after rendering.
pub struct ValidationSummary {
    pub tool_version: String,
    pub op_version: String,
    pub account_label: String,
    pub included_vaults: usize,
    pub excluded_vault_names: Vec<String>,
    pub processed_items: usize,
    pub include_archive: bool,
    pub gaps: GapTracker,
    pub payload_hash: String,
    pub mlock_active: bool,
    pub sheet_count: usize,
    pub pdf_sides: usize,
    pub page_count: usize,
    pub two_up: bool,
    pub duplex: bool,
    pub booklet: bool,
    pub preview_mode: bool,
    pub sample_mode: bool,
    pub output_target: String,
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{n} {plural}")
    }
}

impl ValidationSummary {
    /// Human-readable page/sheet summary shared by the interactive TUI and `stderr` output.
    pub fn layout_description(&self) -> String {
        let sheets = plural(self.sheet_count, "sheet", "sheets");
        let pages = plural(self.page_count, "page", "pages");
        if self.booklet {
            format!("{sheets} duplex (booklet, {pages}; fold in half)")
        } else if self.two_up && self.duplex {
            format!("{sheets} duplex (2-up, {pages})")
        } else if self.two_up {
            format!("{sheets} (2-up, {pages})")
        } else if self.duplex {
            format!("{sheets} duplex ({pages})")
        } else {
            pages
        }
    }

    pub fn format_stderr(&self) -> String {
        let mut out = String::new();
        let mode_tag = if self.sample_mode {
            " (sample)"
        } else if self.preview_mode {
            " (preview — secrets redacted)"
        } else {
            ""
        };
        out.push_str(&format!("op-paper v{}{mode_tag}\n", self.tool_version));

        let excl_str = if self.excluded_vault_names.is_empty() {
            String::new()
        } else {
            format!(
                ", {} excluded ({})",
                self.excluded_vault_names.len(),
                self.excluded_vault_names.join(", ")
            )
        };
        out.push_str(&format!(
            "  Vaults:  {} included{excl_str}\n",
            self.included_vaults
        ));

        let arch_str = if self.include_archive {
            "archived included"
        } else {
            "archived excluded"
        };
        out.push_str(&format!(
            "  Items:   {} ({arch_str})\n",
            self.processed_items
        ));

        let mut notices: Vec<String> = Vec::new();
        if !self.gaps.failed_items.is_empty() {
            notices.push(format!(
                "{} failed in op CLI",
                plural(self.gaps.failed_items.len(), "item", "items")
            ));
        }
        if !self.gaps.unexportable_passkeys.is_empty() {
            notices.push(format!(
                "{} unexportable",
                plural(self.gaps.unexportable_passkeys.len(), "passkey", "passkeys")
            ));
        }
        if !self.gaps.attachment_metadata_only.is_empty() {
            notices.push(format!(
                "{} (metadata only)",
                plural(
                    self.gaps.attachment_metadata_only.len(),
                    "attachment",
                    "attachments"
                )
            ));
        }
        let unk_total = self.gaps.unknown_categories.len() + self.gaps.unknown_field_types.len();
        if unk_total > 0 {
            notices.push(plural(unk_total, "unknown template", "unknown templates"));
        }
        if !notices.is_empty() {
            out.push_str(&format!("  Notices: {}\n", notices.join(", ")));
            for fi in &self.gaps.failed_items {
                out.push_str(&format!(
                    "    ! Skipped: {} / {} — {}\n",
                    fi.vault_name, fi.item_title, fi.detail
                ));
            }
        }

        let peak_kb = (locked_mem::peak_locked_bytes() as f64) / 1024.0;
        let lock_str = if self.mlock_active {
            format!("mlock active ({peak_kb:.1} KiB peak)")
        } else {
            "mlock unavailable (zeroize-only)".to_string()
        };
        out.push_str(&format!("  Memory:  {lock_str}\n"));
        out.push_str(&format!(
            "  Output:  {} — {}\n",
            self.output_target,
            self.layout_description()
        ));
        out
    }
}
