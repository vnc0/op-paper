pub mod cli;

use crate::schema::RawItem;
use serde::Deserialize;
use std::fmt;

#[derive(Debug, Clone, Deserialize)]
pub struct AccountInfo {
    pub url: String,
    pub email: String,
    pub user_uuid: String,
    pub account_uuid: String,
    #[serde(default)]
    pub shorthand: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WhoAmI {
    pub url: String,
    pub email: String,
    pub user_uuid: String,
    pub account_uuid: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub items: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub category: String,
    pub vault: VaultRef,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug)]
pub enum OpError {
    MissingCli,
    UnsupportedVersion(String),
    AuthFailed(String),
    MultipleAccounts(Vec<AccountInfo>),
    CommandFailed(String),
    StreamTruncated { expected: usize, received: usize },
    ParseError(String),
    Io(std::io::Error),
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpError::MissingCli => write!(
                f,
                "1Password CLI (`op`) not found on PATH. Install op v2 from https://developer.1password.com/docs/cli/"
            ),
            OpError::UnsupportedVersion(v) => {
                write!(f, "Unsupported `op` CLI version `{v}`; require >= 2.24.0")
            }
            OpError::AuthFailed(msg) => write!(
                f,
                "1Password authentication failed: {msg}\n\
                 Hint: Ensure 1Password Desktop → Settings → Developer → \"Integrate with 1Password CLI\" is enabled,\n\
                 or run `eval $(op signin)` in this terminal first."
            ),
            OpError::MultipleAccounts(accts) => {
                writeln!(
                    f,
                    "Multiple 1Password accounts detected; pass --account <shorthand|uuid>:"
                )?;
                for a in accts {
                    let label = if a.shorthand.is_empty() {
                        &a.account_uuid
                    } else {
                        &a.shorthand
                    };
                    writeln!(f, "  - {label} ({}, {})", a.url, a.email)?;
                }
                Ok(())
            }
            OpError::CommandFailed(msg) => write!(f, "`op` command failed: {msg}"),
            OpError::StreamTruncated { expected, received } => write!(
                f,
                "Truncated `op item get` stream: expected {expected} items, received {received}"
            ),
            OpError::ParseError(msg) => write!(f, "Failed to parse `op` JSON output: {msg}"),
            OpError::Io(e) => write!(f, "I/O error communicating with `op`: {e}"),
        }
    }
}

impl std::error::Error for OpError {}

impl From<std::io::Error> for OpError {
    fn from(e: std::io::Error) -> Self {
        OpError::Io(e)
    }
}

/// Abstraction over the 1Password CLI so tests can run against synthetic fixtures
/// without touching real vaults.
pub trait OpProvider {
    fn version(&self) -> Result<String, OpError>;
    fn list_accounts(&self) -> Result<Vec<AccountInfo>, OpError>;
    fn whoami(&self, account: Option<&str>) -> Result<WhoAmI, OpError>;
    fn list_vaults(&self, account: Option<&str>) -> Result<Vec<VaultSummary>, OpError>;
    fn list_items(
        &self,
        vault_id: &str,
        account: Option<&str>,
        include_archive: bool,
        tags: &[String],
    ) -> Result<Vec<ItemSummary>, OpError>;

    /// Stream full item JSON objects one at a time, invoking `on_item` for each.
    /// Returns any individual items that `op` itself failed to process (e.g. malformed PEM),
    /// while still failing closed with `StreamTruncated` if items disappear unexplained.
    fn stream_items(
        &self,
        items: &[ItemSummary],
        account: Option<&str>,
        on_item: &mut dyn FnMut(RawItem) -> Result<(), OpError>,
    ) -> Result<Vec<(ItemSummary, String)>, OpError>;

    /// Stream an attachment/document in memory and return its hex SHA-256 digest.
    fn hash_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        file_id: &str,
        is_document: bool,
        account: Option<&str>,
    ) -> Result<String, OpError>;
}

pub const MIN_OP_VERSION: (u32, u32) = (2, 24);

fn parse_major_minor(version_str: &str) -> Option<(u32, u32)> {
    let trimmed = version_str.trim();
    let core = trimmed.split(['-', ' ']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Parse a semver-like `op --version` string (e.g. "2.44.0") and verify it is >= 2.24.0.
pub fn validate_op_version(version_str: &str) -> Result<(), OpError> {
    let Some((major, minor)) = parse_major_minor(version_str) else {
        return Err(OpError::UnsupportedVersion(version_str.trim().to_string()));
    };

    if (major, minor) >= MIN_OP_VERSION {
        Ok(())
    } else {
        Err(OpError::UnsupportedVersion(version_str.trim().to_string()))
    }
}
