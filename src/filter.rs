use crate::op_client::{ItemSummary, VaultSummary};
use crate::schema::normalize::NormalizedItem;
use std::collections::HashMap;

/// Filter vaults by optional `--vault` allowlist and `--exclude-vault` denylist.
/// Matches case-insensitively on vault name or exact match on vault ID.
/// Returns `(included_vaults, excluded_vault_names)`.
pub fn filter_vaults(
    all_vaults: Vec<VaultSummary>,
    include: &[String],
    exclude: &[String],
) -> (Vec<VaultSummary>, Vec<String>) {
    let mut included = Vec::new();
    let mut excluded_names = Vec::new();

    for v in all_vaults {
        let matches_include = include.is_empty()
            || include
                .iter()
                .any(|f| f == &v.id || f.eq_ignore_ascii_case(&v.name));
        let matches_exclude = exclude
            .iter()
            .any(|f| f == &v.id || f.eq_ignore_ascii_case(&v.name));

        if matches_include && !matches_exclude {
            included.push(v);
        } else {
            excluded_names.push(v.name);
        }
    }

    // Sort vaults alphabetically by name, tie-breaking by ID.
    included.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    excluded_names.sort_by_key(|n| n.to_ascii_lowercase());

    (included, excluded_names)
}

/// Build an item-ID → `"Vault / Item Title"` lookup map for resolving `REFERENCE` fields.
pub fn build_reference_lookup(items: &[ItemSummary]) -> HashMap<String, String> {
    items
        .iter()
        .map(|it| (it.id.clone(), format!("{} / {}", it.vault.name, it.title)))
        .collect()
}

/// Group normalized items by vault (preserving vault sort order) and sort items
/// alphabetically by title (case-insensitive, tie-breaking by item ID).
pub fn group_and_sort_items(
    vaults: &[VaultSummary],
    items: Vec<NormalizedItem>,
) -> Vec<(VaultSummary, Vec<NormalizedItem>)> {
    let mut by_vault: HashMap<String, Vec<NormalizedItem>> = HashMap::new();
    for item in items {
        by_vault
            .entry(item.vault_id.clone())
            .or_default()
            .push(item);
    }

    let mut result = Vec::with_capacity(vaults.len());
    for v in vaults {
        let mut vault_items = by_vault.remove(&v.id).unwrap_or_default();
        vault_items.sort_by(|a, b| {
            a.title
                .to_ascii_lowercase()
                .cmp(&b.title.to_ascii_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        result.push((v.clone(), vault_items));
    }

    result
}
