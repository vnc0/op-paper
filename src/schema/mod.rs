pub mod gaps;
pub mod normalize;

use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Deserialize either a missing field, explicit JSON `null`, or a value `T`,
/// falling back to `T::default()` on `null`. Required because `op item get --format json`
/// (Go `encoding/json`) frequently emits explicit `null` for empty slices/strings/numbers.
fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Raw JSON representation of `op item get <id> --format json`.
/// Zeroizes all secret-bearing fields on Drop.
#[derive(Deserialize)]
pub struct RawItem {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub title: String,
    #[serde(default, deserialize_with = "null_default")]
    pub version: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub vault: RawVaultRef,
    #[serde(default, deserialize_with = "null_default")]
    pub category: String,
    #[serde(default, deserialize_with = "null_default")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub favorite: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub created_at: String,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at: String,
    #[serde(default, deserialize_with = "null_default")]
    pub urls: Vec<RawUrl>,
    #[serde(default, deserialize_with = "null_default")]
    pub sections: Vec<RawSection>,
    #[serde(default, deserialize_with = "null_default")]
    pub fields: Vec<RawField>,
    #[serde(default, deserialize_with = "null_default")]
    pub files: Vec<RawFile>,
}

impl Drop for RawItem {
    fn drop(&mut self) {
        self.title.zeroize();
        for t in &mut self.tags {
            t.zeroize();
        }
        for u in &mut self.urls {
            u.label.zeroize();
            u.href.zeroize();
        }
        for f in &mut self.fields {
            f.zeroize_secrets();
        }
    }
}

#[derive(Default, Deserialize)]
pub struct RawVaultRef {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub name: String,
}

#[derive(Default, Deserialize)]
pub struct RawUrl {
    #[serde(default, deserialize_with = "null_default")]
    pub label: String,
    #[serde(default, deserialize_with = "null_default")]
    pub primary: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub href: String,
}

#[derive(Default, Deserialize)]
pub struct RawSection {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub label: String,
}

#[derive(Default, Deserialize)]
pub struct RawSectionRef {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub label: String,
}

#[derive(Default, Deserialize)]
pub struct RawSshFormatValue {
    #[serde(default, deserialize_with = "null_default")]
    pub value: String,
}

#[derive(Default, Deserialize)]
pub struct RawSshFormats {
    #[serde(default)]
    pub openssh: Option<RawSshFormatValue>,
}

#[derive(Default, Deserialize)]
pub struct RawField {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(rename = "type", default, deserialize_with = "null_default")]
    pub field_type: String,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub label: String,
    #[serde(default)]
    pub value: Option<serde_json::Value>,
    /// Ephemeral 6-digit TOTP code returned by `op`; explicitly discarded and zeroized.
    #[serde(default)]
    pub totp: Option<serde_json::Value>,
    #[serde(default)]
    pub section: Option<RawSectionRef>,
    #[serde(default)]
    pub ssh_formats: Option<RawSshFormats>,
    #[serde(default)]
    pub reference: Option<String>,
}

impl RawField {
    pub fn zeroize_secrets(&mut self) {
        if let Some(ref mut v) = self.value {
            zeroize_json_value(v);
        }
        if let Some(ref mut t) = self.totp {
            zeroize_json_value(t);
        }
        if let Some(ref mut fmt) = self.ssh_formats {
            if let Some(ref mut ossh) = fmt.openssh {
                ossh.value.zeroize();
            }
        }
    }
}

fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for v in arr {
                zeroize_json_value(v);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

#[derive(Default, Deserialize)]
pub struct RawFile {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub size: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub content_path: String,
}

/// Extract a string map from a structured JSON object (used for ADDRESS / PASSKEY values).
pub fn json_object_to_map(val: &serde_json::Value) -> Option<BTreeMap<String, String>> {
    let obj = val.as_object()?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => continue,
            other => other.to_string(),
        };
        if !s.is_empty() {
            out.insert(k.clone(), s);
        }
    }
    Some(out)
}
