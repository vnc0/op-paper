# op-paper

Print your 1Password vaults directly to paper.

> [!IMPORTANT]
> **You are probably looking for the [1Password Emergency Kit](https://support.1password.com/emergency-kit/).**
> For most people, the official Emergency Kit is safer and easier to maintain. `op-paper` prints your decrypted vault contents and is only for the unlikely case that 1Password itself goes offline.

`op-paper` reads your vaults in memory via the official [1Password CLI (`op`)](https://developer.1password.com/docs/cli/), formats every item type into a clean PDF, and sends it straight to your printer without writing exports to disk.

![Sample 2-up landscape PDF output with artificial data](assets/sample-2up-preview.png)

## Quick Start

Requires 1Password 8 with **Settings → Developer → Integrate with 1Password CLI** enabled and `op >= 2.24.0`.

```bash
# Interactive: renders in memory, shows page count, lets you pick a printer
op-paper

# Compact 2-up landscape (half the paper) or duplex booklet (fold stack in half)
op-paper --two-up
op-paper --booklet

# Incremental update: print only items added or updated since your last cover date
op-paper --since 2026-12-26 --booklet

# Preview your real vault layout safely on disk (all secrets redacted to █)
op-paper --preview -o preview.pdf

# Try the layout offline with artificial data (no 1Password needed)
op-paper --sample -o sample.pdf
```

### Common Flags

| Flag | Description |
| :--- | :--- |
| `--vault <NAME\|ID>` | Include only specified vault(s) (repeatable) |
| `--exclude-vault <NAME\|ID>` | Exclude specified vault(s) (repeatable) |
| `--tag <TAG>` | Include only items with tag(s) (repeatable) |
| `--include-archive` | Include archived items (excluded by default) |
| `--since <YYYY-MM-DD>` | Print only items created or updated on/after date |
| `--paper <a4\|letter>` | Paper size (default: `a4`) |
| `--two-up` | Two logical pages side-by-side per landscape sheet |
| `--duplex` | Print double-sided |
| `--booklet` | Duplex 2-up saddle-stitch booklet (fold stack in half) |
| `--hash-attachments` | Stream attachments in memory to print SHA-256 digests |
| `--preview` | Write layout preview PDF with secrets redacted to `█` |
| `--sample` | Generate offline sample PDF with artificial data |
| `-o <PATH>` | Write PDF to path (refuses persistent disk unless `--allow-disk-output`) |

## Security Model

- **Zero plaintext on disk:** Streams `op item get - --format json` over an OS pipe; refuses persistent disk `-o` paths unless `--allow-disk-output` is explicitly passed. Output files are created `0600` on Unix.
- **Memory & process hygiene:** Disables core dumps (`RLIMIT_CORE=0`), blocks debugger attach (`PT_DENY_ATTACH` / `PR_SET_DUMPABLE=0`), locks secret pages via page-refcounted `mlock`/`VirtualLock` (+ `MADV_DONTDUMP` on Linux), zeroizes secret buffers on drop (and on `Ctrl+C` at the printer prompt), and redacts panic payloads.
- **Minimal offline supply chain:** Single Rust binary with 10 direct dependencies (plus `windows-sys` on Windows), zero network code, and bundled fonts.
- **Explicit gap reporting:** Surfaces unexportable passkey private keys, metadata-only attachments, and any per-item `op` CLI errors on the cover page and in terminal output.

### What `op-paper` Cannot Protect Against

- **A compromised machine:** If an attacker has root/admin access or can inspect processes while `op-paper` runs, no user-space tool can protect secrets in memory.
- **OS print spoolers and networked printers:** CUPS (`/var/spool/cups`) spools jobs to disk, and Wi-Fi/AirPrint printers may retain jobs in internal memory. For maximum assurance, print over **USB** to a local printer from a clean or live-boot OS.
- **Physical theft:** Paper is a bearer secret. Store sealed in a fireproof safe alongside your 1Password Emergency Kit.

## Build from Source

```bash
cargo build --release --locked
./target/release/op-paper --sample -o sample.pdf
```

## Platform Support

| Platform | Memory Lock | Crash-Dump / Ctrl+C | Printer Picker |
| :--- | :--- | :--- | :--- |
| **macOS** | `mlock` | `RLIMIT_CORE=0`, `PT_DENY_ATTACH`, `SIGINT` | CUPS (`lpstat` + `lp`) |
| **Linux** | `mlock` + `MADV_DONTDUMP` | `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `SIGINT` | CUPS (`lpstat` + `lp`) |
| **Windows** | `VirtualLock` | `SEM_NOGPFAULTERRORBOX`, `SetConsoleCtrlHandler` | Win32 Print Spooler (RAW PDF; set duplex in driver) |

## License

Released into the public domain under [The Unlicense](LICENSE). Bundled IBM Plex Mono font is licensed under [SIL OFL 1.1](assets/fonts/OFL.txt).
