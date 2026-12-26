use crate::schema::gaps::GapTracker;
use crate::schema::{RawField, RawItem, json_object_to_map};
use crate::security::locked_mem::LockedSecret;
use std::collections::HashMap;

/// All known 1Password CLI v2 item categories.
pub const KNOWN_CATEGORIES: &[&str] = &[
    "LOGIN",
    "CREDIT_CARD",
    "IDENTITY",
    "PASSWORD",
    "DOCUMENT",
    "API_CREDENTIAL",
    "BANK_ACCOUNT",
    "CRYPTO_WALLET",
    "DATABASE",
    "DRIVER_LICENSE",
    "EMAIL_ACCOUNT",
    "MEDICAL_RECORD",
    "MEMBERSHIP",
    "OUTDOOR_LICENSE",
    "PASSPORT",
    "REWARD_PROGRAM",
    "SECURE_NOTE",
    "SERVER",
    "SOCIAL_SECURITY_NUMBER",
    "SOFTWARE_LICENSE",
    "SSH_KEY",
    "WIRELESS_ROUTER",
    "CUSTOM",
];

pub const KNOWN_FIELD_TYPES: &[&str] = &[
    "STRING",
    "CONCEALED",
    "EMAIL",
    "URL",
    "OTP",
    "DATE",
    "MONTH_YEAR",
    "ADDRESS",
    "PHONE",
    "MENU",
    "CREDIT_CARD_TYPE",
    "CREDIT_CARD_NUMBER",
    "SSHKEY",
    "PASSKEY",
    "REFERENCE",
    "UNKNOWN",
];

/// Lossless, print-ready internal representation of a single 1Password item.
/// Never implements `Debug` to prevent accidental secret leakage.
pub struct NormalizedItem {
    pub id: String,
    pub title: String,
    pub version: u64,
    pub vault_id: String,
    pub vault_name: String,
    pub category: String,
    pub category_display: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: String,
    pub updated_at: String,
    pub urls: Vec<NormalizedUrl>,
    pub primary_fields: Vec<NormalizedField>,
    pub sections: Vec<NormalizedSection>,
    pub notes: Option<LockedSecret>,
    pub attachments: Vec<AttachmentMeta>,
}

pub struct NormalizedUrl {
    pub label: String,
    pub primary: bool,
    pub href: String,
}

pub struct NormalizedSection {
    pub label: String,
    pub fields: Vec<NormalizedField>,
}

pub struct NormalizedField {
    pub label: String,
    pub kind: FieldKind,
}

pub enum FieldKind {
    Plain(String),
    Concealed(LockedSecret),
    Totp {
        secret_grouped: LockedSecret,
        uri: LockedSecret,
        params_note: Option<String>,
    },
    PrivateKey {
        format_label: String,
        secret: LockedSecret,
    },
    SeedWords(Vec<LockedSecret>),
    Address(Vec<String>),
    Passkey {
        rp_id: String,
        user_name: String,
        credential_id: String,
    },
    Reference {
        resolved: String,
    },
}

pub struct AttachmentMeta {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
}

/// Normalize a `RawItem` into a `NormalizedItem`, recording any export gaps
/// (unexportable passkeys, metadata-only attachments, unknown categories/fields).
/// `ref_lookup` maps item IDs to `"Vault / Item Title"` for `REFERENCE` fields.
pub fn normalize_item(
    raw: RawItem,
    ref_lookup: &HashMap<String, String>,
    gaps: &mut GapTracker,
) -> NormalizedItem {
    let category = raw.category.clone();
    if !KNOWN_CATEGORIES.contains(&category.as_str()) {
        gaps.record_unknown_category(&category);
    }

    let vault_name = if raw.vault.name.is_empty() {
        raw.vault.id.clone()
    } else {
        raw.vault.name.clone()
    };

    let urls: Vec<NormalizedUrl> = raw
        .urls
        .iter()
        .filter(|u| !u.href.is_empty())
        .map(|u| NormalizedUrl {
            label: if u.label.is_empty() {
                "Website".to_string()
            } else {
                u.label.clone()
            },
            primary: u.primary,
            href: u.href.clone(),
        })
        .collect();

    // Preserve declared section ordering.
    let mut section_order: Vec<String> = Vec::new();
    let mut section_labels: HashMap<String, String> = HashMap::new();
    for s in &raw.sections {
        if !section_labels.contains_key(&s.id) {
            section_order.push(s.id.clone());
            section_labels.insert(
                s.id.clone(),
                if s.label.is_empty() {
                    "Additional Fields".to_string()
                } else {
                    s.label.clone()
                },
            );
        }
    }

    let mut primary_fields: Vec<NormalizedField> = Vec::new();
    let mut section_buckets: HashMap<String, Vec<NormalizedField>> = HashMap::new();
    let mut notes: Option<LockedSecret> = None;

    for field in &raw.fields {
        if !field.field_type.is_empty() && !KNOWN_FIELD_TYPES.contains(&field.field_type.as_str()) {
            gaps.record_unknown_field_type(&field.field_type);
        }

        // Separate primary item notes (`purpose == "NOTES"` or `id == "notesPlain"`).
        let is_notes = field.purpose.as_deref() == Some("NOTES") || field.id == "notesPlain";
        if is_notes {
            if let Some(text) = extract_string_value(field) {
                if !text.trim().is_empty() {
                    notes = Some(LockedSecret::new(text));
                }
            }
            continue;
        }

        let Some(norm_field) = normalize_field(
            field,
            &category,
            &vault_name,
            &raw.id,
            &raw.title,
            ref_lookup,
            gaps,
        ) else {
            continue;
        };

        if let Some(sec_ref) = &field.section {
            if !sec_ref.id.is_empty() {
                if !section_labels.contains_key(&sec_ref.id) {
                    section_order.push(sec_ref.id.clone());
                    section_labels.insert(
                        sec_ref.id.clone(),
                        if sec_ref.label.is_empty() {
                            "Additional Fields".to_string()
                        } else {
                            sec_ref.label.clone()
                        },
                    );
                }
                section_buckets
                    .entry(sec_ref.id.clone())
                    .or_default()
                    .push(norm_field);
                continue;
            }
        }

        primary_fields.push(norm_field);
    }

    let mut sections: Vec<NormalizedSection> = Vec::new();
    for sec_id in section_order {
        if let Some(fields) = section_buckets.remove(&sec_id) {
            if !fields.is_empty() {
                let label = section_labels
                    .remove(&sec_id)
                    .unwrap_or_else(|| "Additional Fields".to_string());
                sections.push(NormalizedSection { label, fields });
            }
        }
    }

    let mut attachments = Vec::new();
    for f in &raw.files {
        gaps.record_attachment(&vault_name, &raw.id, &raw.title, &f.name, f.size);
        attachments.push(AttachmentMeta {
            id: f.id.clone(),
            name: f.name.clone(),
            size: f.size,
            sha256: None,
        });
    }

    NormalizedItem {
        id: raw.id.clone(),
        title: raw.title.clone(),
        version: raw.version,
        vault_id: raw.vault.id.clone(),
        vault_name,
        category_display: humanize_category(&category),
        category,
        tags: raw.tags.clone(),
        favorite: raw.favorite,
        created_at: raw.created_at.clone(),
        updated_at: raw.updated_at.clone(),
        urls,
        primary_fields,
        sections,
        notes,
        attachments,
    }
}

fn normalize_field(
    field: &RawField,
    category: &str,
    vault_name: &str,
    item_id: &str,
    item_title: &str,
    ref_lookup: &HashMap<String, String>,
    gaps: &mut GapTracker,
) -> Option<NormalizedField> {
    let label = if field.label.is_empty() {
        if field.id.is_empty() {
            "Field".to_string()
        } else {
            field.id.clone()
        }
    } else {
        field.label.clone()
    };

    match field.field_type.as_str() {
        "PASSKEY" => {
            let (rp_id, user_name, credential_id) = extract_passkey_meta(field);
            gaps.record_passkey(vault_name, item_id, item_title, &rp_id);
            return Some(NormalizedField {
                label,
                kind: FieldKind::Passkey {
                    rp_id,
                    user_name,
                    credential_id,
                },
            });
        }
        "SSHKEY" => {
            // Prefer OpenSSH format if `op` provided it; otherwise use PKCS#8 PEM `value`.
            if let Some(openssh) = field
                .ssh_formats
                .as_ref()
                .and_then(|f| f.openssh.as_ref())
                .map(|v| v.value.clone())
                .filter(|s| !s.trim().is_empty())
            {
                return Some(NormalizedField {
                    label,
                    kind: FieldKind::PrivateKey {
                        format_label: "OpenSSH Private Key".to_string(),
                        secret: LockedSecret::new(openssh),
                    },
                });
            }
            let val = extract_string_value(field)?;
            if val.trim().is_empty() {
                return None;
            }
            let fmt = if val.contains("BEGIN OPENSSH PRIVATE KEY") {
                "OpenSSH Private Key"
            } else {
                "PKCS#8 PEM Private Key"
            };
            return Some(NormalizedField {
                label,
                kind: FieldKind::PrivateKey {
                    format_label: fmt.to_string(),
                    secret: LockedSecret::new(val),
                },
            });
        }
        "OTP" => {
            let uri = extract_string_value(field)?;
            if uri.trim().is_empty() {
                return None;
            }
            let (secret_grouped, params_note) = parse_otpauth_uri(&uri);
            return Some(NormalizedField {
                label,
                kind: FieldKind::Totp {
                    secret_grouped: LockedSecret::new(secret_grouped),
                    uri: LockedSecret::new(uri),
                    params_note,
                },
            });
        }
        "ADDRESS" => {
            let lines = format_address(field)?;
            if lines.is_empty() {
                return None;
            }
            return Some(NormalizedField {
                label,
                kind: FieldKind::Address(lines),
            });
        }
        "DATE" => {
            let raw_val = extract_string_value(field)?;
            if raw_val.trim().is_empty() {
                return None;
            }
            return Some(NormalizedField {
                label,
                kind: FieldKind::Plain(format_date(&raw_val)),
            });
        }
        "MONTH_YEAR" => {
            let raw_val = extract_string_value(field)?;
            if raw_val.trim().is_empty() {
                return None;
            }
            return Some(NormalizedField {
                label,
                kind: FieldKind::Plain(format_month_year(&raw_val)),
            });
        }
        "CREDIT_CARD_NUMBER" => {
            let raw_val = extract_string_value(field)?;
            if raw_val.trim().is_empty() {
                return None;
            }
            return Some(NormalizedField {
                label,
                kind: FieldKind::Concealed(LockedSecret::new(group_card_number(&raw_val))),
            });
        }
        "REFERENCE" => {
            let raw_id = extract_string_value(field)?;
            if raw_id.trim().is_empty() {
                return None;
            }
            let resolved = ref_lookup
                .get(&raw_id)
                .cloned()
                .unwrap_or_else(|| format!("Item ID: {raw_id}"));
            return Some(NormalizedField {
                label,
                kind: FieldKind::Reference { resolved },
            });
        }
        "CONCEALED" => {
            let val = extract_string_value(field)?;
            if val.is_empty() {
                return None;
            }
            // Detect PEM private keys stored inside a generic CONCEALED field.
            if val.contains("-----BEGIN ") && val.contains("PRIVATE KEY-----") {
                return Some(NormalizedField {
                    label,
                    kind: FieldKind::PrivateKey {
                        format_label: "PEM Private Key".to_string(),
                        secret: LockedSecret::new(val),
                    },
                });
            }
            // Detect 12-word or 24-word BIP-39 recovery phrases in CRYPTO_WALLET items.
            if category == "CRYPTO_WALLET" {
                let words: Vec<&str> = val.split_whitespace().collect();
                if words.len() == 12 || words.len() == 24 {
                    let locked_words = words
                        .into_iter()
                        .map(|w| LockedSecret::new(w.to_string()))
                        .collect();
                    return Some(NormalizedField {
                        label,
                        kind: FieldKind::SeedWords(locked_words),
                    });
                }
            }
            return Some(NormalizedField {
                label,
                kind: FieldKind::Concealed(LockedSecret::new(val)),
            });
        }
        _ => {}
    }

    // Default / STRING / EMAIL / URL / DATE / PHONE / MENU / CREDIT_CARD_TYPE / unknown types:
    let val = extract_string_value(field)?;
    if val.trim().is_empty() {
        return None;
    }

    // Treat SSH private keys that might arrive with id=="private_key" as PrivateKey.
    if category == "SSH_KEY" && field.id == "private_key" {
        let fmt = if val.contains("BEGIN OPENSSH PRIVATE KEY") {
            "OpenSSH Private Key"
        } else {
            "PKCS#8 PEM Private Key"
        };
        return Some(NormalizedField {
            label,
            kind: FieldKind::PrivateKey {
                format_label: fmt.to_string(),
                secret: LockedSecret::new(val),
            },
        });
    }

    Some(NormalizedField {
        label,
        kind: FieldKind::Plain(val),
    })
}

fn extract_string_value(field: &RawField) -> Option<String> {
    let val = field.value.as_ref()?;
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn extract_passkey_meta(field: &RawField) -> (String, String, String) {
    if let Some(val) = &field.value {
        if let Some(map) = json_object_to_map(val) {
            let rp_id = map
                .get("rp_id")
                .or_else(|| map.get("rpId"))
                .cloned()
                .unwrap_or_default();
            let user_name = map
                .get("user_name")
                .or_else(|| map.get("userName"))
                .cloned()
                .unwrap_or_default();
            let cred_id = map
                .get("credential_id")
                .or_else(|| map.get("credentialId"))
                .cloned()
                .unwrap_or_default();
            return (rp_id, user_name, cred_id);
        }
        if let Some(s) = val.as_str() {
            return (s.to_string(), String::new(), String::new());
        }
    }
    (String::new(), String::new(), String::new())
}

fn format_address(field: &RawField) -> Option<Vec<String>> {
    let val = field.value.as_ref()?;
    if let Some(map) = json_object_to_map(val) {
        let mut lines = Vec::new();
        if let Some(street) = map.get("street") {
            lines.push(street.clone());
        }
        let mut city_line = Vec::new();
        if let Some(city) = map.get("city") {
            city_line.push(city.clone());
        }
        if let Some(state) = map.get("state") {
            city_line.push(state.clone());
        }
        if let Some(zip) = map.get("zip").or_else(|| map.get("postal_code")) {
            city_line.push(zip.clone());
        }
        if !city_line.is_empty() {
            lines.push(city_line.join(", "));
        }
        if let Some(country) = map.get("country") {
            lines.push(country.clone());
        }
        return Some(lines);
    }
    val.as_str().map(|s| {
        s.lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    })
}

pub fn format_date(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse::<i64>() {
        if let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(ts) {
            return format!(
                "{:04}-{:02}-{:02}",
                dt.year(),
                u8::from(dt.month()),
                dt.day()
            );
        }
    }
    trimmed.to_string()
}

pub fn format_month_year(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 6 {
        // YYYYMM -> MM/YYYY
        format!("{}/{}", &digits[4..6], &digits[0..4])
    } else {
        raw.to_string()
    }
}

pub fn group_card_number(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 12 && digits.len() <= 19 {
        digits
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        raw.to_string()
    }
}

/// Parse an `otpauth://totp/...` URI into a 4-char grouped Base32 secret and optional
/// non-default parameters note (`algorithm`, `digits`, `period`).
pub fn parse_otpauth_uri(uri: &str) -> (String, Option<String>) {
    let query = uri.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut secret = String::new();
    let mut algorithm = None;
    let mut digits = None;
    let mut period = None;

    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = v.to_ascii_uppercase(),
                "algorithm" if !v.eq_ignore_ascii_case("SHA1") => {
                    algorithm = Some(v.to_uppercase())
                }
                "digits" if v != "6" => digits = Some(v.to_string()),
                "period" if v != "30" => period = Some(format!("{v}s")),
                _ => {}
            }
        }
    }

    let grouped = if secret.is_empty() {
        uri.to_string()
    } else {
        secret
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let mut notes = Vec::new();
    if let Some(a) = algorithm {
        notes.push(format!("alg={a}"));
    }
    if let Some(d) = digits {
        notes.push(format!("digits={d}"));
    }
    if let Some(p) = period {
        notes.push(format!("period={p}"));
    }
    let params_note = if notes.is_empty() {
        None
    } else {
        Some(notes.join(", "))
    };

    (grouped, params_note)
}

pub fn humanize_category(cat: &str) -> String {
    cat.split('_')
        .map(|w| match w {
            "API" | "SSH" | "SSN" => w.to_string(),
            _ => {
                let mut chars = w.chars();
                match chars.next() {
                    Some(first) => {
                        let rest: String = chars.as_str().to_ascii_lowercase();
                        format!("{}{}", first.to_ascii_uppercase(), rest)
                    }
                    None => String::new(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Safe non-secret field labels whose `Plain` values may be shown in `--preview`.
/// Everything else fails closed and is redacted to `█` blocks so passwords saved
/// as `type: "STRING"` (e.g. browser auto-captured `"Passwort *"` fields) never leak.
const SAFE_PREVIEW_LABELS: &[&str] = &[
    "username",
    "benutzername",
    "user",
    "login",
    "email",
    "e-mail",
    "e-mail-adresse",
    "registered email",
    "website",
    "url",
    "server",
    "imap server",
    "smtp server",
    "hostname",
    "host",
    "port",
    "database",
    "type",
    "typ",
    "version",
    "bank name",
    "bank",
    "cardholder",
    "cardholder name",
    "inhaber",
    "full name",
    "first name",
    "last name",
    "vorname",
    "nachname",
    "name",
    "company",
    "company name",
    "firma",
    "group",
    "issuing country",
    "country",
    "land",
    "wireless security",
    "network name",
    "network name (ssid)",
    "ssid",
    "fingerprint",
    "public key",
    "wallet address",
    "expiry",
    "expiry date",
    "ablaufdatum",
    "valid from",
    "order number",
    "bestellnummer",
    "licensed to",
    "lizenziert für",
    "license class",
    "healthcare professional",
    "swift / bic",
    "swift",
    "bic",
];

fn is_safe_preview_label(label: &str) -> bool {
    let normalized = label.trim().to_ascii_lowercase();
    SAFE_PREVIEW_LABELS.contains(&normalized.as_str())
}

/// Redact all secrets and non-allowlisted fields in-place into `█` blocks while preserving
/// exact field labels, sections, line counts, URLs, and strictly allowlisted non-secret values
/// (usernames, websites, bank names, etc.) so `--preview` matches the real layout & page count
/// without leaking passwords stored as `type: "STRING"`.
pub fn redact_for_preview(item: &mut NormalizedItem) {
    for f in &mut item.primary_fields {
        redact_field(&f.label, &mut f.kind);
    }
    for sec in &mut item.sections {
        for f in &mut sec.fields {
            redact_field(&f.label, &mut f.kind);
        }
    }
    if let Some(notes) = item.notes.take() {
        let redacted_notes: String = notes
            .expose()
            .lines()
            .map(|line| {
                let len = line.chars().count();
                if len == 0 {
                    String::new()
                } else {
                    "█".repeat(len.min(64))
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        item.notes = Some(LockedSecret::new(redacted_notes));
    }
}

fn redact_field(label: &str, kind: &mut FieldKind) {
    match kind {
        FieldKind::Plain(s) => {
            if !is_safe_preview_label(label) {
                let len = s.chars().count().clamp(4, 24);
                *s = "█".repeat(len);
            }
        }
        FieldKind::Address(lines) => {
            for l in lines.iter_mut() {
                let len = l.chars().count().clamp(4, 24);
                *l = "█".repeat(len);
            }
        }
        FieldKind::Concealed(sec) => {
            let len = sec.expose().chars().count().clamp(4, 24);
            *sec = LockedSecret::new("█".repeat(len));
        }
        FieldKind::Totp {
            secret_grouped,
            uri,
            ..
        } => {
            *secret_grouped = LockedSecret::new("████ ████ ████ ████".to_string());
            *uri = LockedSecret::new(String::new());
        }
        FieldKind::PrivateKey { secret, .. } => {
            let redacted: String = secret
                .expose()
                .lines()
                .map(|line| {
                    if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
                        line.to_string()
                    } else {
                        let len = line.chars().count().clamp(8, 64);
                        "█".repeat(len)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            *secret = LockedSecret::new(redacted);
        }
        FieldKind::SeedWords(words) => {
            for w in words.iter_mut() {
                *w = LockedSecret::new("████████".to_string());
            }
        }
        FieldKind::Passkey { .. } | FieldKind::Reference { .. } => {}
    }
}
