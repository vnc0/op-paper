use clap::Parser;
use op_paper::cli::{CliArgs, ExitError};
use op_paper::op_client::OpProvider;
use op_paper::op_client::cli::CliOpProvider;
use op_paper::printer;
use op_paper::sample::SampleOpProvider;
use op_paper::security::fs_check::{stderr_is_tty, stdout_is_tty};
use op_paper::{build_pdf_in_memory, check_output_safety, run_pipeline, security};
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::io::BufRead;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

/// Create an output file with strict owner-only permissions (`0o600` on Unix)
/// so written PDFs are never world-readable under default umask.
fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn read_tty_line() -> Result<String, ExitError> {
    let mut line = String::new();
    #[cfg(unix)]
    {
        let tty = File::open("/dev/tty").map_err(|e| {
            ExitError::usage(format!(
                "Cannot open /dev/tty for interactive prompt ({e}); pass -y/--yes"
            ))
        })?;
        let mut reader = io::BufReader::new(tty);
        if let Err(e) = reader.read_line(&mut line) {
            if e.kind() == io::ErrorKind::Interrupted || security::sigint_received() {
                return Err(ExitError {
                    code: 130,
                    message: "Interrupted (Ctrl+C). Secrets zeroized from memory.".to_string(),
                });
            }
            return Err(ExitError::runtime(e.to_string()));
        }
    }
    #[cfg(not(unix))]
    {
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| ExitError::runtime(e.to_string()))?;
    }
    if security::sigint_received() {
        return Err(ExitError {
            code: 130,
            message: "Interrupted (Ctrl+C). Secrets zeroized from memory.".to_string(),
        });
    }
    Ok(line)
}

fn main() -> ExitCode {
    let hardening = security::harden_process();
    security::install_sigint_handler();
    let args = CliArgs::parse();

    let cli_provider = CliOpProvider::default();
    let sample_provider = SampleOpProvider;
    let provider: &dyn OpProvider = if args.sample {
        &sample_provider
    } else {
        &cli_provider
    };

    let mut confirm_fn = |prompt: &str| -> Result<bool, ExitError> {
        if !stderr_is_tty() {
            return Err(ExitError::usage(
                "Non-interactive session detected; pass -y/--yes to confirm streaming decrypted secrets.",
            ));
        }
        let mut err = io::stderr().lock();
        write!(err, "{prompt}").map_err(|e| ExitError::runtime(e.to_string()))?;
        err.flush().map_err(|e| ExitError::runtime(e.to_string()))?;
        let line = read_tty_line()?;
        let ans = line.trim().to_ascii_lowercase();
        Ok(ans == "y" || ans == "yes")
    };

    let mut stderr = io::stderr();

    // Interactive Printer TUI Mode:
    // When running directly in a terminal with no `-o` path (and not `--dry-run`),
    // render in locked memory, show exact page count, and let the user pick a printer.
    if args.output.is_none() && !args.dry_run && stdout_is_tty() && stderr_is_tty() {
        let built = match build_pdf_in_memory(
            &args,
            provider,
            &hardening,
            "interactive printer selection",
            &mut confirm_fn,
            &mut stderr,
        ) {
            Ok(Some(pair)) => pair,
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {}", e.message);
                return ExitCode::from(e.code as u8);
            }
        };

        let (rendered, summary) = built;
        let paper_label = match args.paper {
            op_paper::cli::PaperArg::A4 => "A4",
            op_paper::cli::PaperArg::Letter => "Letter",
        };

        eprintln!();
        eprintln!("op-paper — Ready to Print");
        eprintln!(
            "  Scope:    {} vault(s), {} item(s)",
            summary.included_vaults, summary.processed_items
        );
        eprintln!(
            "  Document: {} ({paper_label})",
            summary.layout_description()
        );
        let mut notices = Vec::new();
        if !summary.gaps.failed_items.is_empty() {
            notices.push(format!(
                "{} failed in op CLI",
                summary.gaps.failed_items.len()
            ));
        }
        if !summary.gaps.unexportable_passkeys.is_empty() {
            notices.push(format!(
                "{} passkeys unexportable",
                summary.gaps.unexportable_passkeys.len()
            ));
        }
        if !summary.gaps.attachment_metadata_only.is_empty() {
            notices.push(format!(
                "{} attachments (metadata only)",
                summary.gaps.attachment_metadata_only.len()
            ));
        }
        if !notices.is_empty() {
            eprintln!("  Notices:  {}", notices.join(", "));
            for fi in &summary.gaps.failed_items {
                eprintln!(
                    "    ! Skipped: {} / {} ({})",
                    fi.vault_name, fi.item_title, fi.detail
                );
            }
        }

        let printers = match printer::list_printers() {
            Ok(p) => p,
            Err(e) => {
                drop(rendered);
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };

        if printers.is_empty() {
            drop(rendered);
            eprintln!(
                "\nNo printers found via `lpstat`. Pipe to a printer or use `-o <ramdisk-path>`."
            );
            return ExitCode::from(1);
        }

        eprintln!("\nSelect printer:");
        for (i, p) in printers.iter().enumerate() {
            let def = if p.is_default { " (default)" } else { "" };
            eprintln!(
                "  [{}] {}{}  [{}]",
                i + 1,
                p.name,
                def,
                p.connection.label()
            );
        }
        eprintln!("  [0] Cancel (zeroize memory and exit)");

        let choice: usize = loop {
            eprint!("\nChoice [0-{}]: ", printers.len());
            let _ = io::stderr().flush();
            let line = match read_tty_line() {
                Ok(l) => l,
                Err(e) => {
                    drop(rendered);
                    eprintln!("error: {}", e.message);
                    return ExitCode::from(e.code as u8);
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "0" {
                break 0;
            }
            if let Ok(n) = trimmed.parse::<usize>() {
                if n <= printers.len() {
                    break n;
                }
            }
            eprintln!("Please enter a number between 0 and {}.", printers.len());
        };

        if choice == 0 {
            drop(rendered);
            eprintln!("Cancelled. Secrets zeroized from memory.");
            return ExitCode::SUCCESS;
        }

        let selected = &printers[choice - 1];
        let duplex_mode = if args.booklet || (args.two_up && args.duplex) {
            printer::DuplexMode::ShortEdge
        } else if args.duplex {
            printer::DuplexMode::LongEdge
        } else {
            printer::DuplexMode::None
        };
        let print_res =
            printer::send_pdf_to_printer(&selected.name, rendered.bytes.as_slice(), duplex_mode);
        // Zeroize PDF bytes from memory immediately after handing off to `lp`.
        drop(rendered);

        match print_res {
            Ok(job_msg) => {
                eprintln!(
                    "Sent {} to printer \"{}\".",
                    summary.layout_description(),
                    selected.name
                );
                if args.booklet {
                    eprintln!(
                        "  Fold the printed stack in half along the center line to form your booklet."
                    );
                }
                if !job_msg.is_empty() {
                    eprintln!("  {job_msg}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let output_target = match check_output_safety(&args, stdout_is_tty()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}", e.message);
            return ExitCode::from(e.code as u8);
        }
    };

    let result = match &args.output {
        Some(path) if !args.dry_run => {
            let mut file = match create_private_file(path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: failed to open `{}`: {e}", path.display());
                    return ExitCode::from(1);
                }
            };
            run_pipeline(
                &args,
                provider,
                &hardening,
                &output_target,
                &mut confirm_fn,
                &mut file,
                &mut stderr,
            )
        }
        _ => {
            let mut stdout = io::stdout().lock();
            run_pipeline(
                &args,
                provider,
                &hardening,
                &output_target,
                &mut confirm_fn,
                &mut stdout,
                &mut stderr,
            )
        }
    };

    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e.message);
            ExitCode::from(e.code as u8)
        }
    }
}
