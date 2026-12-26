use crate::render::pdf::PaperSize;
use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PaperArg {
    Letter,
    A4,
}

impl From<PaperArg> for PaperSize {
    fn from(p: PaperArg) -> Self {
        match p {
            PaperArg::Letter => PaperSize::Letter,
            PaperArg::A4 => PaperSize::A4,
        }
    }
}

/// Zero-disk, memory-locked 1Password CLI cold-storage PDF generator.
#[derive(Parser, Debug, Clone)]
#[command(name = "op-paper", version, about)]
pub struct CliArgs {
    /// Write PDF to path instead of stdout (refuses persistent disk unless --allow-disk-output is set)
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Explicitly allow writing plaintext PDF to persistent storage
    #[arg(long = "allow-disk-output")]
    pub allow_disk_output: bool,

    /// Paper size
    #[arg(long = "paper", value_enum, default_value_t = PaperArg::A4)]
    pub paper: PaperArg,

    /// Place two logical pages side-by-side on each landscape sheet (uses half the paper)
    #[arg(long = "two-up")]
    pub two_up: bool,

    /// Print double-sided (long-edge in 1-up, short-edge in 2-up/booklet)
    #[arg(long = "duplex")]
    pub duplex: bool,

    /// Print as a duplex 2-up saddle-stitch booklet (fold stack in half to make an A5 book)
    #[arg(long = "booklet")]
    pub booklet: bool,

    /// 1Password account shorthand or UUID
    #[arg(long = "account")]
    pub account: Option<String>,

    /// Include only specified vault(s) by name or ID (repeatable)
    #[arg(long = "vault")]
    pub vaults: Vec<String>,

    /// Exclude specified vault(s) by name or ID (repeatable)
    #[arg(long = "exclude-vault")]
    pub exclude_vaults: Vec<String>,

    /// Include only items matching tag(s) (repeatable)
    #[arg(long = "tag")]
    pub tags: Vec<String>,

    /// Include archived items (excluded by default)
    #[arg(long = "include-archive")]
    pub include_archive: bool,

    /// Print only items created or updated on/after this date (YYYY-MM-DD or RFC3339)
    #[arg(long = "since", value_name = "DATE")]
    pub since: Option<String>,

    /// Stream attachments in memory to print SHA-256 digests
    #[arg(long = "hash-attachments")]
    pub hash_attachments: bool,

    /// Fail closed if OS denies mlock() for secret buffers
    #[arg(long = "strict-mlock")]
    pub strict_mlock: bool,

    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long = "yes")]
    pub yes: bool,

    /// Fetch metadata only (op item list) and print scope/counts without fetching secrets
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Render a layout preview PDF with real fields/non-secret values and redacted secrets (█)
    #[arg(long = "preview")]
    pub preview: bool,

    /// Render a complete offline sample PDF with artificial data covering all item categories
    #[arg(long = "sample")]
    pub sample: bool,
}

/// Structured exit codes matching the specification.
#[derive(Debug)]
pub struct ExitError {
    pub code: i32,
    pub message: String,
}

impl ExitError {
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: msg.into(),
        }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: msg.into(),
        }
    }

    pub fn op_auth(msg: impl Into<String>) -> Self {
        Self {
            code: 3,
            message: msg.into(),
        }
    }

    pub fn stream(msg: impl Into<String>) -> Self {
        Self {
            code: 4,
            message: msg.into(),
        }
    }

    pub fn strict_mlock(msg: impl Into<String>) -> Self {
        Self {
            code: 5,
            message: msg.into(),
        }
    }
}
