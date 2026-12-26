/// Non-secret export gap warnings collected while normalizing vault items.
#[derive(Debug, Default, Clone)]
pub struct GapTracker {
    pub failed_items: Vec<GapEntry>,
    pub unexportable_passkeys: Vec<GapEntry>,
    pub attachment_metadata_only: Vec<GapEntry>,
    pub unknown_categories: Vec<String>,
    pub unknown_field_types: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GapEntry {
    pub vault_name: String,
    pub item_id: String,
    pub item_title: String,
    pub detail: String,
}

impl GapTracker {
    pub fn record_failed_item(
        &mut self,
        vault_name: &str,
        item_id: &str,
        item_title: &str,
        reason: &str,
    ) {
        self.failed_items.push(GapEntry {
            vault_name: vault_name.to_string(),
            item_id: item_id.to_string(),
            item_title: item_title.to_string(),
            detail: reason.to_string(),
        });
    }

    pub fn record_passkey(
        &mut self,
        vault_name: &str,
        item_id: &str,
        item_title: &str,
        rp_id: &str,
    ) {
        self.unexportable_passkeys.push(GapEntry {
            vault_name: vault_name.to_string(),
            item_id: item_id.to_string(),
            item_title: item_title.to_string(),
            detail: if rp_id.is_empty() {
                "WebAuthn passkey".to_string()
            } else {
                format!("rp_id={rp_id}")
            },
        });
    }

    pub fn record_attachment(
        &mut self,
        vault_name: &str,
        item_id: &str,
        item_title: &str,
        filename: &str,
        size: u64,
    ) {
        self.attachment_metadata_only.push(GapEntry {
            vault_name: vault_name.to_string(),
            item_id: item_id.to_string(),
            item_title: item_title.to_string(),
            detail: format!("{filename} ({} bytes)", size),
        });
    }

    pub fn record_unknown_category(&mut self, category: &str) {
        if !self.unknown_categories.iter().any(|c| c == category) {
            self.unknown_categories.push(category.to_string());
        }
    }

    pub fn record_unknown_field_type(&mut self, field_type: &str) {
        if !self.unknown_field_types.iter().any(|t| t == field_type) {
            self.unknown_field_types.push(field_type.to_string());
        }
    }
}
