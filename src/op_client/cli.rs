use crate::op_client::{AccountInfo, ItemSummary, OpError, OpProvider, VaultSummary, WhoAmI};
use crate::schema::RawItem;
use sha2::{Digest, Sha256};
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroize;

/// Resolve `op` from standard trusted system/Homebrew directories before falling back to `$PATH`.
fn trusted_op_binary() -> String {
    for candidate in ["/opt/homebrew/bin/op", "/usr/local/bin/op", "/usr/bin/op"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "op".to_string()
}

/// Minimal `BufRead` wrapper whose 8 KiB read buffer is deterministically zeroized on `Drop`.
struct ZeroizingBufReader<R: Read> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
}

impl<R: Read> ZeroizingBufReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: vec![0u8; 8192],
            pos: 0,
            cap: 0,
        }
    }
}

impl<R: Read> Read for ZeroizingBufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for ZeroizingBufReader<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.pos >= self.cap {
            self.buf.as_mut_slice().zeroize();
            self.pos = 0;
            self.cap = self.inner.read(&mut self.buf)?;
        }
        Ok(&self.buf[self.pos..self.cap])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.cap);
    }
}

impl<R: Read> Drop for ZeroizingBufReader<R> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Production `OpProvider` backed by the official 1Password CLI (`op`).
#[derive(Debug, Clone)]
pub struct CliOpProvider {
    op_bin: String,
}

impl Default for CliOpProvider {
    fn default() -> Self {
        Self {
            op_bin: trusted_op_binary(),
        }
    }
}

impl CliOpProvider {
    pub fn with_binary(op_bin: impl Into<String>) -> Self {
        Self {
            op_bin: op_bin.into(),
        }
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(&self.op_bin);
        // Inherit stdin so `op` detects the interactive TTY and can trigger
        // 1Password 8 desktop app biometric unlock (Touch ID / Windows Hello).
        cmd.stdin(Stdio::inherit());
        cmd
    }

    fn run_json_output(&self, args: &[&str]) -> Result<Vec<u8>, OpError> {
        let output = self.base_cmd().args(args).output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                OpError::MissingCli
            } else {
                OpError::Io(e)
            }
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if stderr.contains("not signed in")
                || stderr.contains("sign in")
                || stderr.contains("biometric")
                || stderr.contains("account is locked")
            {
                return Err(OpError::AuthFailed(stderr));
            }
            return Err(OpError::CommandFailed(stderr));
        }

        Ok(output.stdout)
    }

    fn stream_batch(
        &self,
        items: &[ItemSummary],
        account: Option<&str>,
        on_item: &mut dyn FnMut(RawItem) -> Result<(), OpError>,
    ) -> Result<(std::collections::HashSet<String>, String, bool), OpError> {
        let mut cmd = Command::new(&self.op_bin);
        cmd.args(["item", "get", "-", "--format", "json"]);
        if let Some(a) = account {
            cmd.args(["--account", a]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                OpError::MissingCli
            } else {
                OpError::Io(e)
            }
        })?;

        let mut stdin_payload = String::with_capacity(items.len() * 64);
        for item in items {
            let line = serde_json::json!({
                "id": item.id,
                "vault": { "id": item.vault.id }
            });
            stdin_payload.push_str(&line.to_string());
            stdin_payload.push('\n');
        }

        let mut child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| OpError::CommandFailed("Failed to open stdin pipe to `op`".into()))?;
        let writer_handle = std::thread::spawn(move || -> std::io::Result<()> {
            child_stdin.write_all(stdin_payload.as_bytes())?;
            child_stdin.flush()?;
            drop(child_stdin);
            Ok(())
        });

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| OpError::CommandFailed("Failed to open stdout pipe from `op`".into()))?;
        let reader = ZeroizingBufReader::new(stdout);
        let stream = serde_json::Deserializer::from_reader(reader).into_iter::<RawItem>();

        let mut received_ids = std::collections::HashSet::with_capacity(items.len());
        let mut first_err: Option<OpError> = None;

        for next_item in stream {
            match next_item {
                Ok(raw_item) => {
                    received_ids.insert(raw_item.id.clone());
                    if let Err(e) = on_item(raw_item) {
                        first_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    first_err = Some(OpError::ParseError(format!(
                        "JSON stream error ({:?}) after {} item(s), at line {}, column {}",
                        e.classify(),
                        received_ids.len(),
                        e.line(),
                        e.column()
                    )));
                    break;
                }
            }
        }

        let _ = writer_handle.join();
        let status = child.wait()?;

        let mut stderr_buf = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut stderr_buf);
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        Ok((received_ids, stderr_buf, status.success()))
    }
}

/// Parse `op item get -` per-line error messages such as:
/// `[ERROR] 2026/12/26 20:28:12 unable to process line 403: PEM block contains more than just private key`
fn parse_op_line_errors(stderr: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        if let Some((_, rest)) = line.split_once("unable to process line ") {
            if let Some((num_str, reason)) = rest.split_once(':') {
                if let Ok(line_num) = num_str.trim().parse::<usize>() {
                    out.push((line_num, reason.trim().to_string()));
                }
            }
        }
    }
    out
}

impl OpProvider for CliOpProvider {
    fn version(&self) -> Result<String, OpError> {
        let out = self.run_json_output(&["--version"])?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn list_accounts(&self) -> Result<Vec<AccountInfo>, OpError> {
        let out = self.run_json_output(&["account", "list", "--format", "json"])?;
        serde_json::from_slice(&out).map_err(|e| OpError::ParseError(e.to_string()))
    }

    fn whoami(&self, account: Option<&str>) -> Result<WhoAmI, OpError> {
        let mut args = vec!["whoami", "--format", "json"];
        if let Some(a) = account {
            args.push("--account");
            args.push(a);
        }
        let out = self.run_json_output(&args)?;
        serde_json::from_slice(&out).map_err(|e| OpError::ParseError(e.to_string()))
    }

    fn list_vaults(&self, account: Option<&str>) -> Result<Vec<VaultSummary>, OpError> {
        let mut args = vec!["vault", "list", "--format", "json"];
        if let Some(a) = account {
            args.push("--account");
            args.push(a);
        }
        let out = self.run_json_output(&args)?;
        serde_json::from_slice(&out).map_err(|e| OpError::ParseError(e.to_string()))
    }

    fn list_items(
        &self,
        vault_id: &str,
        account: Option<&str>,
        include_archive: bool,
        tags: &[String],
    ) -> Result<Vec<ItemSummary>, OpError> {
        let mut args: Vec<String> = vec![
            "item".into(),
            "list".into(),
            "--vault".into(),
            vault_id.into(),
            "--format".into(),
            "json".into(),
        ];
        if let Some(a) = account {
            args.push("--account".into());
            args.push(a.into());
        }
        if include_archive {
            args.push("--include-archive".into());
        }
        if !tags.is_empty() {
            args.push("--tags".into());
            args.push(tags.join(","));
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self.run_json_output(&arg_refs)?;
        serde_json::from_slice(&out).map_err(|e| OpError::ParseError(e.to_string()))
    }

    fn stream_items(
        &self,
        items: &[ItemSummary],
        account: Option<&str>,
        on_item: &mut dyn FnMut(RawItem) -> Result<(), OpError>,
    ) -> Result<Vec<(ItemSummary, String)>, OpError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut all_failed: Vec<(ItemSummary, String)> = Vec::new();
        let mut offset = 0usize;

        while offset < items.len() {
            let batch = &items[offset..];
            let (received_ids, stderr_text, success) =
                self.stream_batch(batch, account, on_item)?;

            if success && received_ids.len() == batch.len() {
                break;
            }

            let line_errors = parse_op_line_errors(&stderr_text);
            if line_errors.is_empty() {
                if !success {
                    return Err(OpError::CommandFailed(stderr_text.trim().to_string()));
                }
                return Err(OpError::StreamTruncated {
                    expected: batch.len(),
                    received: received_ids.len(),
                });
            }

            // Record every explicitly errored line from `op`.
            let mut max_failed_idx = 0usize;
            for (line_num, reason) in &line_errors {
                if *line_num >= 1 && *line_num <= batch.len() {
                    let idx = *line_num - 1;
                    max_failed_idx = max_failed_idx.max(idx);
                    if !received_ids.contains(&batch[idx].id) {
                        all_failed.push((batch[idx].clone(), reason.clone()));
                    }
                }
            }

            // Case 1: `op` skipped the bad line(s) and processed the rest of the batch.
            if received_ids.len() + line_errors.len() == batch.len() {
                break;
            }

            // Case 2: `op` stopped at `max_failed_idx`; resume cleanly from the next item.
            let next_offset = offset + max_failed_idx + 1;
            if next_offset <= offset {
                return Err(OpError::CommandFailed(stderr_text.trim().to_string()));
            }
            offset = next_offset;
        }

        Ok(all_failed)
    }

    fn hash_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        file_id: &str,
        is_document: bool,
        account: Option<&str>,
    ) -> Result<String, OpError> {
        let mut cmd = Command::new(&self.op_bin);
        if is_document {
            cmd.args(["document", "get", item_id, "--vault", vault_id]);
        } else {
            let reference = format!("op://{vault_id}/{item_id}/{file_id}");
            cmd.args(["read", &reference]);
        }
        if let Some(a) = account {
            cmd.args(["--account", a]);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                OpError::MissingCli
            } else {
                OpError::Io(e)
            }
        })?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| OpError::CommandFailed("Failed to open stdout for attachment".into()))?;

        let mut hasher = Sha256::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = stdout.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
            chunk[..n].zeroize();
        }
        chunk.zeroize();

        let status = child.wait()?;
        if !status.success() {
            let mut stderr_buf = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut stderr_buf);
            }
            return Err(OpError::CommandFailed(stderr_buf.trim().to_string()));
        }

        let digest = hasher.finalize();
        Ok(hex_encode(&digest))
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
