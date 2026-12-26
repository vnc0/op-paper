use std::collections::HashMap;
#[cfg(not(windows))]
use std::io::Write;
#[cfg(not(windows))]
use std::path::Path;
#[cfg(not(windows))]
use std::process::{Command, Stdio};

/// Resolve a trusted system CUPS binary (`/usr/bin/<name>`) before falling back to `$PATH`,
/// preventing `$PATH` hijacking of the print stream.
#[cfg(not(windows))]
fn cups_binary(name: &str) -> String {
    let sys_path = format!("/usr/bin/{name}");
    if Path::new(&sys_path).is_file() {
        sys_path
    } else {
        name.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterConnection {
    Usb,
    Network(String),
    Unknown,
}

impl PrinterConnection {
    pub fn label(&self) -> String {
        match self {
            PrinterConnection::Usb => "USB (recommended)".to_string(),
            PrinterConnection::Network(scheme) => {
                format!("NETWORK/{scheme} — warning: printer may cache jobs")
            }
            PrinterConnection::Unknown => "local/other".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterInfo {
    pub name: String,
    pub is_default: bool,
    pub connection: PrinterConnection,
}

/// Discover installed printers.
/// - On macOS/Linux: queries CUPS via `lpstat` (`-p`, `-e`, `-d`, `-v`) with `LC_ALL=C`.
/// - On Windows: queries the Win32 Print Spooler (`EnumPrintersW`).
#[cfg(not(windows))]
pub fn list_printers() -> Result<Vec<PrinterInfo>, String> {
    let p_out = run_lpstat(&["-p"]).unwrap_or_default();
    let e_out = run_lpstat(&["-e"]).unwrap_or_default();
    let d_out = run_lpstat(&["-d"]).unwrap_or_default();
    let v_out = run_lpstat(&["-v"]).unwrap_or_default();
    Ok(parse_lpstat_output(&p_out, &e_out, &d_out, &v_out))
}

#[cfg(windows)]
pub fn list_printers() -> Result<Vec<PrinterInfo>, String> {
    use windows_sys::Win32::Graphics::Printing::{
        EnumPrintersW, GetDefaultPrinterW, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL,
        PRINTER_INFO_2W,
    };

    let mut def_len: u32 = 0;
    unsafe { GetDefaultPrinterW(std::ptr::null_mut(), &mut def_len) };
    let default_name = if def_len > 0 {
        let mut buf = vec![0u16; def_len as usize];
        let ok = unsafe { GetDefaultPrinterW(buf.as_mut_ptr(), &mut def_len) != 0 };
        if ok {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    } else {
        None
    };

    let flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    unsafe {
        EnumPrintersW(
            flags,
            std::ptr::null_mut(),
            2,
            std::ptr::null_mut(),
            0,
            &mut needed,
            &mut returned,
        );
    }
    if needed == 0 {
        return Ok(Vec::new());
    }

    let mut raw = vec![0u8; needed as usize];
    let ok = unsafe {
        EnumPrintersW(
            flags,
            std::ptr::null_mut(),
            2,
            raw.as_mut_ptr(),
            needed,
            &mut needed,
            &mut returned,
        ) != 0
    };
    if !ok {
        return Err("Win32 EnumPrintersW failed".to_string());
    }

    let infos = unsafe {
        std::slice::from_raw_parts(raw.as_ptr() as *const PRINTER_INFO_2W, returned as usize)
    };
    let mut printers = Vec::with_capacity(infos.len());
    for info in infos {
        if info.pPrinterName.is_null() {
            continue;
        }
        let name = unsafe { wide_ptr_to_string(info.pPrinterName) };
        let port = if info.pPortName.is_null() {
            String::new()
        } else {
            unsafe { wide_ptr_to_string(info.pPortName) }
        };
        let port_upper = port.to_ascii_uppercase();
        let connection = if port_upper.starts_with("USB") {
            PrinterConnection::Usb
        } else if port_upper.starts_with("IP_")
            || port_upper.starts_with("WSD")
            || port_upper.contains("://")
        {
            PrinterConnection::Network("win32-net".to_string())
        } else {
            PrinterConnection::Unknown
        };
        let is_default = default_name.as_deref() == Some(name.as_str());
        printers.push(PrinterInfo {
            name,
            is_default,
            connection,
        });
    }

    printers.sort_by(|a, b| {
        let a_usb = matches!(a.connection, PrinterConnection::Usb);
        let b_usb = matches!(b.connection, PrinterConnection::Usb);
        b_usb
            .cmp(&a_usb)
            .then_with(|| b.is_default.cmp(&a.is_default))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    Ok(printers)
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

#[cfg(not(windows))]
fn run_lpstat(args: &[&str]) -> Result<String, String> {
    let out = Command::new(cups_binary("lpstat"))
        .env("LC_ALL", "C")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to run `lpstat`: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Pure parser for `lpstat -p`, `lpstat -e`, `lpstat -d`, and `lpstat -v` output.
pub fn parse_lpstat_output(p_out: &str, e_out: &str, d_out: &str, v_out: &str) -> Vec<PrinterInfo> {
    let default_name = d_out.lines().find_map(|line| {
        line.split_once(':')
            .map(|(_, rhs)| rhs.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let mut uri_by_name: HashMap<String, String> = HashMap::new();
    for line in v_out.lines() {
        // Format: `device for <name>: <uri>`
        if let Some(rest) = line.strip_prefix("device for ") {
            if let Some((name, uri)) = rest.split_once(':') {
                uri_by_name.insert(name.trim().to_string(), uri.trim().to_string());
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    let mut printers = Vec::new();

    for line in p_out.lines() {
        // Format: `printer <name> is idle. ...` or `printer <name> disabled ...`
        if let Some(rest) = line.strip_prefix("printer ") {
            if let Some(name) = rest.split_whitespace().next() {
                let name = name.to_string();
                if seen.insert(name.clone()) {
                    let is_default = default_name.as_deref() == Some(name.as_str());
                    let connection = classify_uri(uri_by_name.get(&name).map(String::as_str));
                    printers.push(PrinterInfo {
                        name,
                        is_default,
                        connection,
                    });
                }
            }
        }
    }

    // Merge driverless/AirPrint destinations reported by `lpstat -e` (one printer name per line).
    for line in e_out.lines() {
        let name = line.trim();
        if !name.is_empty() && !name.contains(' ') && seen.insert(name.to_string()) {
            let is_default = default_name.as_deref() == Some(name);
            let connection = match uri_by_name.get(name) {
                Some(uri) => classify_uri(Some(uri.as_str())),
                None => PrinterConnection::Network("airprint/ipp".to_string()),
            };
            printers.push(PrinterInfo {
                name: name.to_string(),
                is_default,
                connection,
            });
        }
    }

    // Sort USB printers first, then default, then alphabetical.
    printers.sort_by(|a, b| {
        let a_usb = matches!(a.connection, PrinterConnection::Usb);
        let b_usb = matches!(b.connection, PrinterConnection::Usb);
        b_usb
            .cmp(&a_usb)
            .then_with(|| b.is_default.cmp(&a.is_default))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    printers
}

fn classify_uri(uri: Option<&str>) -> PrinterConnection {
    let Some(u) = uri else {
        return PrinterConnection::Unknown;
    };
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("usb://") {
        PrinterConnection::Usb
    } else if let Some((scheme, _)) = lower.split_once("://") {
        if matches!(
            scheme,
            "ipp" | "ipps" | "dnssd" | "socket" | "lpd" | "http" | "https" | "smb"
        ) {
            PrinterConnection::Network(scheme.to_string())
        } else {
            PrinterConnection::Unknown
        }
    } else {
        PrinterConnection::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplexMode {
    None,
    LongEdge,
    ShortEdge,
}

/// Send in-memory PDF bytes to the selected printer.
#[cfg(not(windows))]
pub fn send_pdf_to_printer(
    printer_name: &str,
    pdf_bytes: &[u8],
    duplex: DuplexMode,
) -> Result<String, String> {
    let mut cmd = Command::new(cups_binary("lp"));
    cmd.env("LC_ALL", "C").args(["-d", printer_name]);
    match duplex {
        DuplexMode::None => {}
        DuplexMode::LongEdge => {
            cmd.args(["-o", "sides=two-sided-long-edge"]);
        }
        DuplexMode::ShortEdge => {
            cmd.args(["-o", "sides=two-sided-short-edge"]);
        }
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn `lp`: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(pdf_bytes)
            .map_err(|e| format!("Failed to write PDF to `lp`: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("Failed to flush PDF to `lp`: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for `lp`: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("`lp` failed: {err}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(windows)]
pub fn send_pdf_to_printer(
    printer_name: &str,
    pdf_bytes: &[u8],
    _duplex: DuplexMode,
) -> Result<String, String> {
    use windows_sys::Win32::Graphics::Printing::{
        ClosePrinter, DOC_INFO_1W, EndDocPrinter, EndPagePrinter, OpenPrinterW, StartDocPrinterW,
        StartPagePrinter, WritePrinter,
    };

    let mut name_w: Vec<u16> = printer_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut handle = std::ptr::null_mut();
    let opened =
        unsafe { OpenPrinterW(name_w.as_mut_ptr(), &mut handle, std::ptr::null_mut()) != 0 };
    if !opened || handle.is_null() {
        return Err(format!("Win32 OpenPrinterW failed for `{printer_name}`"));
    }

    let mut doc_name: Vec<u16> = "op-paper backup"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut datatype: Vec<u16> = "RAW".encode_utf16().chain(std::iter::once(0)).collect();
    let doc_info = DOC_INFO_1W {
        pDocName: doc_name.as_mut_ptr(),
        pOutputFile: std::ptr::null_mut(),
        pDatatype: datatype.as_mut_ptr(),
    };

    let job_id = unsafe { StartDocPrinterW(handle, 1, &doc_info) };
    if job_id == 0 {
        unsafe { ClosePrinter(handle) };
        return Err("Win32 StartDocPrinterW failed (printer driver may not accept RAW PDF)".into());
    }

    let page_ok = unsafe { StartPagePrinter(handle) != 0 };
    let mut written: u32 = 0;
    let write_ok = if page_ok {
        unsafe {
            WritePrinter(
                handle,
                pdf_bytes.as_ptr() as *const core::ffi::c_void,
                pdf_bytes.len() as u32,
                &mut written,
            ) != 0
        }
    } else {
        false
    };

    unsafe {
        EndPagePrinter(handle);
        EndDocPrinter(handle);
        ClosePrinter(handle);
    }

    if !write_ok || written as usize != pdf_bytes.len() {
        return Err("Win32 WritePrinter failed to write full PDF".into());
    }
    Ok(format!("Win32 spool job #{job_id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cups_lpstat_and_classifies_usb_vs_network() {
        let p_out = "\
printer Office_Laser is idle.  enabled since Fri Dec 26 10:00:00 2026
printer Home_USB_Brother is idle.  enabled since Fri Dec 26 10:00:00 2026
";
        let d_out = "system default destination: Office_Laser\n";
        let v_out = "\
device for Office_Laser: dnssd://HP%20Smart%20Tank._ipps._tcp.local./
device for Home_USB_Brother: usb://Brother/HL-L2350DW?serial=ABC123
";
        let list = parse_lpstat_output(p_out, "HP_Smart_Tank_7300_series__120226_\n", d_out, v_out);
        assert_eq!(list.len(), 3);
        // USB printer sorted first
        assert_eq!(list[0].name, "Home_USB_Brother");
        assert_eq!(list[0].connection, PrinterConnection::Usb);
        assert!(!list[0].is_default);

        assert_eq!(list[1].name, "Office_Laser");
        assert!(list[1].is_default);
        assert_eq!(
            list[1].connection,
            PrinterConnection::Network("dnssd".to_string())
        );

        assert_eq!(list[2].name, "HP_Smart_Tank_7300_series__120226_");
        assert_eq!(
            list[2].connection,
            PrinterConnection::Network("airprint/ipp".to_string())
        );
    }
}
