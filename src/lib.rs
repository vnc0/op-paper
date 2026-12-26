pub mod cli;
pub mod filter;
pub mod op_client;
pub mod printer;
pub mod render;
pub mod sample;
pub mod schema;
pub mod security;
pub mod verify;

use crate::cli::{CliArgs, ExitError};
use crate::op_client::{OpError, OpProvider, validate_op_version};
use crate::render::pdf::{DocumentMeta, RenderedPdf, render_pdf};
use crate::schema::gaps::GapTracker;
use crate::schema::normalize::{NormalizedItem, normalize_item, redact_for_preview};
use crate::security::HardeningStatus;
use crate::security::fs_check::{StorageKind, classify_output_path};
use crate::verify::{ValidationSummary, compute_payload_hash};
use std::io::Write;
use time::OffsetDateTime;

/// Validate output safety before touching any vault secrets.
pub fn check_output_safety(args: &CliArgs, stdout_is_tty: bool) -> Result<String, ExitError> {
    if args.dry_run {
        return Ok("none (dry-run)".to_string());
    }

    match &args.output {
        None => {
            if stdout_is_tty {
                return Err(ExitError::usage(
                    "Refusing to write raw PDF secrets to an interactive terminal (stdout is a TTY).\n\
                     Pipe to a printer (`op-paper | lp -d <usb-printer>`) or pass `-o <ramdisk-path>`.",
                ));
            }
            Ok("stdout".to_string())
        }
        Some(path) => match classify_output_path(path) {
            StorageKind::RamDisk | StorageKind::SpecialDeviceOrPipe => {
                Ok(path.display().to_string())
            }
            StorageKind::PersistentDisk(fs_desc) => {
                if args.sample || args.preview {
                    Ok(path.display().to_string())
                } else if args.allow_disk_output {
                    Ok(format!("{} (persistent disk: {})", path.display(), fs_desc))
                } else {
                    Err(ExitError::usage(format!(
                        "Refusing to write plaintext PDF to persistent storage `{}` ({fs_desc}).\n\
                         Pipe to stdout/lp, use a RAM disk (tmpfs), use --preview / --sample,\n\
                         or pass --allow-disk-output explicitly.",
                        path.display()
                    )))
                }
            }
        },
    }
}

/// Parse `--since` accepting either `YYYY-MM-DD` (expanded to `YYYY-MM-DDT00:00:00Z`)
/// or an RFC3339 UTC timestamp (e.g. `2026-12-26T19:02:33Z`).
/// Returns `(display_label, normalized_rfc3339_cutoff)`.
pub fn parse_since_cutoff(raw: &str) -> Result<(String, String), ExitError> {
    let trimmed = raw.trim();
    if trimmed.len() == 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        let y: i32 = trimmed[0..4].parse().map_err(|_| {
            ExitError::usage(format!(
                "Invalid --since date `{trimmed}`; expected YYYY-MM-DD"
            ))
        })?;
        let m: u8 = trimmed[5..7].parse().map_err(|_| {
            ExitError::usage(format!(
                "Invalid --since date `{trimmed}`; expected YYYY-MM-DD"
            ))
        })?;
        let d: u8 = trimmed[8..10].parse().map_err(|_| {
            ExitError::usage(format!(
                "Invalid --since date `{trimmed}`; expected YYYY-MM-DD"
            ))
        })?;
        let month = time::Month::try_from(m)
            .map_err(|_| ExitError::usage(format!("Invalid month in --since date `{trimmed}`")))?;
        time::Date::from_calendar_date(y, month, d).map_err(|_| {
            ExitError::usage(format!("Invalid calendar date in --since `{trimmed}`"))
        })?;
        return Ok((trimmed.to_string(), format!("{trimmed}T00:00:00Z")));
    }

    // Also accept RFC3339 timestamps directly (lexicographically comparable in UTC).
    if trimmed.len() >= 20 && trimmed.contains('T') && trimmed.ends_with('Z') {
        let date_part = &trimmed[0..10];
        let _ = parse_since_cutoff(date_part)?;
        return Ok((trimmed.to_string(), trimmed.to_string()));
    }

    Err(ExitError::usage(format!(
        "Invalid --since `{trimmed}`; expected YYYY-MM-DD (e.g. 2026-12-26) or UTC RFC3339 timestamp"
    )))
}

/// Render the PDF strictly in locked memory and return `(RenderedPdf, ValidationSummary)`.
/// Used directly by interactive printer mode in `main` (so `LockedBytes` is never copied)
/// and wrapped by `run_pipeline` for `stdout` / file output.
pub fn build_pdf_in_memory(
    args: &CliArgs,
    provider: &dyn OpProvider,
    hardening: &HardeningStatus,
    output_target: &str,
    confirm_fn: &mut dyn FnMut(&str) -> Result<bool, ExitError>,
    err_writer: &mut dyn Write,
) -> Result<Option<(RenderedPdf, ValidationSummary)>, ExitError> {
    if args.strict_mlock && !hardening.mlock_available {
        return Err(ExitError::strict_mlock(
            "--strict-mlock requested, but OS denied mlock() (check RLIMIT_MEMLOCK)",
        ));
    }

    for w in &hardening.warnings {
        let _ = writeln!(err_writer, "warning: {w}");
    }

    // Refuse unattended OP_SERVICE_ACCOUNT_TOKEN dumps.
    if std::env::var_os("OP_SERVICE_ACCOUNT_TOKEN").is_some() {
        return Err(ExitError::usage(
            "OP_SERVICE_ACCOUNT_TOKEN detected in environment. Unset it and use 1Password desktop biometric integration.",
        ));
    }

    // Validate `--since` upfront before touching `op`.
    let since_parsed = match &args.since {
        Some(s) => Some(parse_since_cutoff(s)?),
        None => None,
    };

    // Step 1: Verify op CLI version & account selection.
    let op_version = provider.version().map_err(map_op_err)?;
    validate_op_version(&op_version).map_err(map_op_err)?;

    let account_arg = match &args.account {
        Some(a) => Some(a.as_str()),
        None => {
            let accounts = provider.list_accounts().map_err(map_op_err)?;
            if accounts.len() > 1 {
                return Err(ExitError::usage(
                    OpError::MultipleAccounts(accounts).to_string(),
                ));
            }
            None
        }
    };

    // Step 2: Enumerate vaults FIRST — in `op` v2 with desktop app integration,
    // `op vault list` actively triggers the biometric (Touch ID) unlock prompt,
    // whereas `op whoami` is passive and fails with "account is not signed in" if not yet authorized.
    let all_vaults = provider.list_vaults(account_arg).map_err(map_op_err)?;
    let (included_vaults, excluded_vault_names) =
        filter::filter_vaults(all_vaults, &args.vaults, &args.exclude_vaults);

    let whoami = provider.whoami(account_arg).map_err(map_op_err)?;
    let account_label = format!("{} ({})", whoami.url, whoami.email);

    // Step 3: Enumerate item metadata across included vaults.
    let mut item_summaries = Vec::new();
    for v in &included_vaults {
        let mut list = provider
            .list_items(&v.id, account_arg, args.include_archive, &args.tags)
            .map_err(map_op_err)?;
        item_summaries.append(&mut list);
    }

    // Build reference lookup from ALL scoped items before applying `--since` filter,
    // so REFERENCE links in updated items still resolve to unchanged items' titles.
    let ref_lookup = filter::build_reference_lookup(&item_summaries);

    if let Some((ref label, ref cutoff)) = since_parsed {
        item_summaries.retain(|it| {
            let ts = if !it.updated_at.is_empty() {
                it.updated_at.as_str()
            } else {
                it.created_at.as_str()
            };
            // If `op` omitted timestamps, include conservatively; otherwise require >= cutoff.
            ts.is_empty() || ts >= cutoff.as_str()
        });
        if item_summaries.is_empty() && !args.dry_run {
            let _ = writeln!(
                err_writer,
                "No items created or updated since {label}; nothing to render."
            );
            return Ok(None);
        }
    }

    if args.dry_run {
        let _ = writeln!(err_writer, "op-paper dry-run (no secrets fetched)");
        let _ = writeln!(err_writer, "  Account:         {account_label}");
        let _ = writeln!(err_writer, "  op CLI:          v{op_version}");
        let _ = writeln!(
            err_writer,
            "  Included Vaults: {} ({})",
            included_vaults.len(),
            included_vaults
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if !excluded_vault_names.is_empty() {
            let _ = writeln!(
                err_writer,
                "  Excluded Vaults: {}",
                excluded_vault_names.join(", ")
            );
        }
        let _ = writeln!(err_writer, "  Scoped Items:    {}", item_summaries.len());
        return Ok(None);
    }

    // Interactive confirmation gate before streaming decrypted secrets (skipped for --preview / --sample).
    if !args.yes && !args.preview && !args.sample {
        let prompt = format!(
            "Vaults: {} | Items: {} | Output: {}\nProceed to stream {} decrypted items in memory? [y/N] ",
            included_vaults.len(),
            item_summaries.len(),
            output_target,
            item_summaries.len()
        );
        if !confirm_fn(&prompt)? {
            return Err(ExitError::usage("Aborted by user before fetching secrets."));
        }
    }

    // Step 4: Stream items in memory, normalize, and redact secrets immediately if `--preview` is set.
    let mut gaps = GapTracker::default();
    let mut normalized_items: Vec<NormalizedItem> = Vec::with_capacity(item_summaries.len());

    let failed = provider
        .stream_items(&item_summaries, account_arg, &mut |raw_item| {
            let mut norm = normalize_item(raw_item, &ref_lookup, &mut gaps);
            if args.preview {
                redact_for_preview(&mut norm);
            } else if (args.hash_attachments || args.sample) && !norm.attachments.is_empty() {
                let is_doc = norm.category == "DOCUMENT";
                for att in &mut norm.attachments {
                    let hash = provider.hash_attachment(
                        &norm.vault_id,
                        &norm.id,
                        &att.id,
                        is_doc,
                        account_arg,
                    )?;
                    att.sha256 = Some(hash);
                }
            }
            normalized_items.push(norm);
            Ok(())
        })
        .map_err(map_op_err)?;

    for (summary, reason) in failed {
        gaps.record_failed_item(&summary.vault.name, &summary.id, &summary.title, &reason);
    }

    let processed_items = normalized_items.len();
    let vault_groups = filter::group_and_sort_items(&included_vaults, normalized_items);
    let payload_hash = compute_payload_hash(&vault_groups);

    let now = OffsetDateTime::now_utc();
    let today_utc = format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let generated_utc = format!(
        "{today_utc} {:02}:{:02}:{:02} UTC",
        now.hour(),
        now.minute(),
        now.second()
    );

    let next_since = since_parsed
        .as_ref()
        .map(|(l, _)| l.as_str())
        .unwrap_or(today_utc.as_str());
    let next_update_cmd = if args.sample {
        None
    } else {
        Some(build_next_update_cmd(args, next_since))
    };

    let meta = DocumentMeta {
        generated_utc,
        account_label: account_label.clone(),
        include_archive: args.include_archive,
        excluded_vault_names: excluded_vault_names.clone(),
        since_label: since_parsed.as_ref().map(|(l, _)| l.clone()),
        since_cutoff_rfc3339: since_parsed.as_ref().map(|(_, c)| c.clone()),
        next_update_cmd,
        paper: args.paper.into(),
        two_up: args.two_up || args.booklet,
        duplex: args.duplex || args.booklet,
        booklet: args.booklet,
        preview_mode: args.preview,
        sample_mode: args.sample,
    };

    // Step 5: Render 2-pass PDF in memory into LockedBytes.
    let rendered = render_pdf(&meta, &vault_groups, &gaps).map_err(ExitError::runtime)?;

    // Drop decrypted item structs immediately now that PDF bytes are rendered.
    drop(vault_groups);

    let summary = ValidationSummary {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        op_version,
        account_label,
        included_vaults: included_vaults.len(),
        excluded_vault_names,
        processed_items,
        include_archive: args.include_archive,
        gaps,
        payload_hash,
        mlock_active: hardening.mlock_available,
        sheet_count: rendered.sheet_count,
        pdf_sides: rendered.pdf_sides,
        page_count: rendered.page_count,
        two_up: args.two_up || args.booklet,
        duplex: args.duplex || args.booklet,
        booklet: args.booklet,
        preview_mode: args.preview,
        sample_mode: args.sample,
        output_target: output_target.to_string(),
    };

    Ok(Some((rendered, summary)))
}

/// Core end-to-end pipeline writing the rendered PDF to `out_writer` and summary to `err_writer`.
pub fn run_pipeline(
    args: &CliArgs,
    provider: &dyn OpProvider,
    hardening: &HardeningStatus,
    output_target: &str,
    confirm_fn: &mut dyn FnMut(&str) -> Result<bool, ExitError>,
    out_writer: &mut dyn Write,
    err_writer: &mut dyn Write,
) -> Result<Option<ValidationSummary>, ExitError> {
    let Some((rendered, summary)) = build_pdf_in_memory(
        args,
        provider,
        hardening,
        output_target,
        confirm_fn,
        err_writer,
    )?
    else {
        return Ok(None);
    };

    out_writer
        .write_all(rendered.bytes.as_slice())
        .map_err(|e| ExitError::runtime(format!("Failed to write PDF output: {e}")))?;
    out_writer
        .flush()
        .map_err(|e| ExitError::runtime(format!("Failed to flush PDF output: {e}")))?;

    // Drop rendered PDF LockedBytes (triggers zeroize + munlock).
    drop(rendered);

    let _ = write!(err_writer, "{}", summary.format_stderr());
    Ok(Some(summary))
}

fn build_next_update_cmd(args: &CliArgs, since_date: &str) -> String {
    let mut parts = vec!["op-paper".to_string(), format!("--since {since_date}")];
    for v in &args.vaults {
        parts.push(format!("--vault {v}"));
    }
    for v in &args.exclude_vaults {
        parts.push(format!("--exclude-vault {v}"));
    }
    for t in &args.tags {
        parts.push(format!("--tag {t}"));
    }
    if args.include_archive {
        parts.push("--include-archive".to_string());
    }
    if args.paper == crate::cli::PaperArg::Letter {
        parts.push("--paper letter".to_string());
    }
    if args.booklet {
        parts.push("--booklet".to_string());
    } else {
        if args.two_up {
            parts.push("--two-up".to_string());
        }
        if args.duplex {
            parts.push("--duplex".to_string());
        }
    }
    parts.join(" ")
}

fn map_op_err(err: OpError) -> ExitError {
    match err {
        OpError::MissingCli | OpError::UnsupportedVersion(_) | OpError::AuthFailed(_) => {
            ExitError::op_auth(err.to_string())
        }
        OpError::MultipleAccounts(_) => ExitError::usage(err.to_string()),
        OpError::StreamTruncated { .. } | OpError::ParseError(_) => {
            ExitError::stream(err.to_string())
        }
        OpError::CommandFailed(_) | OpError::Io(_) => ExitError::runtime(err.to_string()),
    }
}
