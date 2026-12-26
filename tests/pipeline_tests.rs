use op_paper::cli::{CliArgs, PaperArg};
#[cfg(unix)]
use op_paper::op_client::cli::CliOpProvider;
use op_paper::op_client::{
    AccountInfo, ItemSummary, OpError, OpProvider, VaultRef, VaultSummary, WhoAmI,
};
use op_paper::run_pipeline;
use op_paper::schema::RawItem;
use op_paper::security::HardeningStatus;
use std::sync::atomic::{AtomicUsize, Ordering};

struct MockOpProvider {
    fixture_json: String,
    stream_calls: AtomicUsize,
}

impl MockOpProvider {
    fn from_fixture() -> Self {
        let fixture_json = include_str!("fixtures/synthetic_vault.json").to_string();
        Self {
            fixture_json,
            stream_calls: AtomicUsize::new(0),
        }
    }

    fn all_raw_items(&self) -> Vec<RawItem> {
        serde_json::from_str(&self.fixture_json).expect("valid synthetic fixture")
    }
}

impl OpProvider for MockOpProvider {
    fn version(&self) -> Result<String, OpError> {
        Ok("2.30.0".to_string())
    }

    fn list_accounts(&self) -> Result<Vec<AccountInfo>, OpError> {
        Ok(vec![AccountInfo {
            url: "https://my.1password.com".to_string(),
            email: "alice@example.org".to_string(),
            user_uuid: "USER123".to_string(),
            account_uuid: "ACCT123".to_string(),
            shorthand: "personal".to_string(),
        }])
    }

    fn whoami(&self, _account: Option<&str>) -> Result<WhoAmI, OpError> {
        Ok(WhoAmI {
            url: "https://my.1password.com".to_string(),
            email: "alice@example.org".to_string(),
            user_uuid: "USER123".to_string(),
            account_uuid: "ACCT123".to_string(),
        })
    }

    fn list_vaults(&self, _account: Option<&str>) -> Result<Vec<VaultSummary>, OpError> {
        Ok(vec![
            VaultSummary {
                id: "vault_personal".to_string(),
                name: "Personal".to_string(),
                items: 5,
            },
            VaultSummary {
                id: "vault_infra".to_string(),
                name: "Infrastructure".to_string(),
                items: 2,
            },
            VaultSummary {
                id: "vault_work".to_string(),
                name: "Shared-Work".to_string(),
                items: 0,
            },
        ])
    }

    fn list_items(
        &self,
        vault_id: &str,
        _account: Option<&str>,
        _include_archive: bool,
        _tags: &[String],
    ) -> Result<Vec<ItemSummary>, OpError> {
        let items = self.all_raw_items();
        Ok(items
            .into_iter()
            .filter(|it| it.vault.id == vault_id)
            .map(|it| ItemSummary {
                id: it.id.clone(),
                title: it.title.clone(),
                category: it.category.clone(),
                vault: VaultRef {
                    id: it.vault.id.clone(),
                    name: it.vault.name.clone(),
                },
                tags: it.tags.clone(),
                favorite: it.favorite,
                created_at: it.created_at.clone(),
                updated_at: it.updated_at.clone(),
            })
            .collect())
    }

    fn stream_items(
        &self,
        items: &[ItemSummary],
        _account: Option<&str>,
        on_item: &mut dyn FnMut(RawItem) -> Result<(), OpError>,
    ) -> Result<Vec<(ItemSummary, String)>, OpError> {
        self.stream_calls.fetch_add(1, Ordering::SeqCst);
        let all = self.all_raw_items();
        let wanted: std::collections::HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        for raw in all {
            if wanted.contains(raw.id.as_str()) {
                on_item(raw)?;
            }
        }
        Ok(Vec::new())
    }

    fn hash_attachment(
        &self,
        _vault_id: &str,
        _item_id: &str,
        file_id: &str,
        _is_document: bool,
        _account: Option<&str>,
    ) -> Result<String, OpError> {
        Ok(format!("deadbeef_{file_id}"))
    }
}

fn default_args() -> CliArgs {
    CliArgs {
        output: None,
        allow_disk_output: false,
        paper: PaperArg::Letter,
        two_up: false,
        duplex: false,
        booklet: false,
        account: None,
        vaults: vec![],
        exclude_vaults: vec!["Shared-Work".to_string()],
        tags: vec![],
        include_archive: false,
        since: None,
        hash_attachments: true,
        strict_mlock: false,
        yes: true,
        dry_run: false,
        preview: false,
        sample: false,
    }
}

fn test_hardening() -> HardeningStatus {
    HardeningStatus {
        core_dumps_disabled: true,
        dumpable_disabled: true,
        mlock_available: true,
        warnings: vec![],
    }
}

#[test]
fn end_to_end_pdf_generation_and_determinism() {
    let provider = MockOpProvider::from_fixture();
    let args = default_args();
    let hardening = test_hardening();

    let mut pdf_out_1 = Vec::new();
    let mut stderr_1 = Vec::new();
    let mut confirm = |_: &str| Ok(true);

    let summary_1 = run_pipeline(
        &args,
        &provider,
        &hardening,
        "stdout",
        &mut confirm,
        &mut pdf_out_1,
        &mut stderr_1,
    )
    .expect("pipeline should succeed")
    .expect("summary expected");

    assert!(
        pdf_out_1.starts_with(b"%PDF-1.7"),
        "must emit valid PDF 1.7 header"
    );
    assert!(
        pdf_out_1.windows(5).any(|w| w == b"%%EOF"),
        "must end with %%EOF"
    );
    assert_eq!(summary_1.processed_items, 7);
    assert_eq!(summary_1.included_vaults, 2);
    assert_eq!(summary_1.excluded_vault_names, vec!["Shared-Work"]);
    assert_eq!(summary_1.gaps.unexportable_passkeys.len(), 1);
    assert_eq!(summary_1.gaps.attachment_metadata_only.len(), 1);
    assert_eq!(
        summary_1.gaps.unknown_categories,
        vec!["FUTURE_QUANTUM_KEY"]
    );
    assert_eq!(summary_1.gaps.unknown_field_types, vec!["QUANTUM_LATTICE"]);
    assert!(
        summary_1.page_count >= 4,
        "cover + toc + 2 vaults >= 4 pages"
    );

    // Second run must produce the exact same canonical payload hash.
    let mut pdf_out_2 = Vec::new();
    let mut stderr_2 = Vec::new();
    let summary_2 = run_pipeline(
        &args,
        &provider,
        &hardening,
        "stdout",
        &mut confirm,
        &mut pdf_out_2,
        &mut stderr_2,
    )
    .expect("second pipeline run should succeed")
    .expect("summary expected");

    assert_eq!(summary_1.payload_hash, summary_2.payload_hash);
}

#[test]
fn dry_run_fetches_no_secrets() {
    let provider = MockOpProvider::from_fixture();
    let mut args = default_args();
    args.dry_run = true;

    let mut pdf_out = Vec::new();
    let mut stderr = Vec::new();
    let mut confirm = |_: &str| Ok(true);

    let res = run_pipeline(
        &args,
        &provider,
        &test_hardening(),
        "none (dry-run)",
        &mut confirm,
        &mut pdf_out,
        &mut stderr,
    )
    .expect("dry-run should succeed");

    assert!(res.is_none());
    assert!(pdf_out.is_empty());
    assert_eq!(
        provider.stream_calls.load(Ordering::SeqCst),
        0,
        "dry-run must never call stream_items"
    );
}

#[test]
fn preview_keeps_real_structure_and_redacts_all_secrets() {
    let provider = MockOpProvider::from_fixture();
    let mut args = default_args();
    args.preview = true;
    args.yes = false;

    let mut pdf_out = Vec::new();
    let mut stderr = Vec::new();
    let mut confirm = |_: &str| panic!("preview should not prompt for confirmation");

    let summary = run_pipeline(
        &args,
        &provider,
        &test_hardening(),
        "preview.pdf (zero-secret layout preview)",
        &mut confirm,
        &mut pdf_out,
        &mut stderr,
    )
    .expect("preview should succeed")
    .expect("summary expected");

    assert!(pdf_out.starts_with(b"%PDF-1.7"));
    assert_eq!(summary.processed_items, 7);
    // Real passkey & attachment warnings must appear accurately in preview!
    assert_eq!(summary.gaps.unexportable_passkeys.len(), 1);
    assert_eq!(summary.gaps.attachment_metadata_only.len(), 1);
    assert_eq!(summary.gaps.unknown_categories, vec!["FUTURE_QUANTUM_KEY"]);

    // Verify no secret bytes appear in the preview PDF or payload hash matches redacted content.
    let raw_str = String::from_utf8_lossy(&pdf_out);
    assert!(!raw_str.contains("CANARY_SECRET_LOGIN"));
    assert!(!raw_str.contains("CANARY_BACKUP_CODE"));
    assert!(!raw_str.contains("JBSWY3DPEHPK3PXP"));
}

#[test]
fn preview_redacts_string_typed_passwords_fail_closed() {
    use op_paper::schema::gaps::GapTracker;
    use op_paper::schema::normalize::{FieldKind, normalize_item, redact_for_preview};
    use std::collections::HashMap;

    // Simulate a browser-captured password stored by 1Password as `type: "STRING"`
    let raw: RawItem = serde_json::from_str(
        r#"{
            "id": "bauhaus_01",
            "title": "BAUHAUS",
            "vault": { "id": "v1", "name": "Geteilt" },
            "category": "LOGIN",
            "sections": [{ "id": "sec1", "label": "Gespeichert auf www.bauhaus.info" }],
            "fields": [
                { "id": "u", "type": "STRING", "label": "username", "value": "alice@example.org" },
                { "id": "p", "type": "STRING", "label": "Passwort *", "value": "LEAKED_STRING_PASSWORD", "section": { "id": "sec1", "label": "Gespeichert auf www.bauhaus.info" } }
            ]
        }"#,
    )
    .unwrap();

    let mut gaps = GapTracker::default();
    let mut norm = normalize_item(raw, &HashMap::new(), &mut gaps);
    redact_for_preview(&mut norm);

    // Username (allowlisted) stays visible
    match &norm.primary_fields[0].kind {
        FieldKind::Plain(v) => assert_eq!(v, "alice@example.org"),
        _ => panic!("expected plain username"),
    }
    // `Passwort *` (STRING-typed, not allowlisted) MUST be redacted!
    match &norm.sections[0].fields[0].kind {
        FieldKind::Plain(v) => {
            assert!(!v.contains("LEAKED_STRING_PASSWORD"));
            assert!(v.chars().all(|c| c == '█'));
        }
        _ => panic!("expected redacted plain field"),
    }
}

#[test]
fn date_and_category_formatting_handles_all_types() {
    use op_paper::schema::normalize::{format_date, humanize_category};

    assert_eq!(format_date("1715040000"), "2024-05-07");
    assert_eq!(format_date("-315619200"), "1960-01-01");
    assert_eq!(format_date("2026-12-26"), "2026-12-26");

    assert_eq!(humanize_category("API_CREDENTIAL"), "API Credential");
    assert_eq!(humanize_category("SSH_KEY"), "SSH Key");
    assert_eq!(humanize_category("SOFTWARE_LICENSE"), "Software License");
    assert_eq!(humanize_category("IDENTITY"), "Identity");
}

#[test]
fn sample_mode_renders_all_categories_offline() {
    use op_paper::sample::SampleOpProvider;

    let mut args = default_args();
    args.exclude_vaults.clear();
    args.sample = true;
    args.yes = false;

    let mut pdf_out = Vec::new();
    let mut stderr = Vec::new();
    let mut confirm = |_: &str| panic!("--sample must not prompt for confirmation");

    let summary = run_pipeline(
        &args,
        &SampleOpProvider,
        &test_hardening(),
        "sample.pdf (artificial sample PDF)",
        &mut confirm,
        &mut pdf_out,
        &mut stderr,
    )
    .expect("sample mode should succeed")
    .expect("summary expected");

    assert!(pdf_out.starts_with(b"%PDF-1.7"));
    assert_eq!(summary.processed_items, 24);
    assert_eq!(summary.included_vaults, 2);
    assert_eq!(summary.gaps.unexportable_passkeys.len(), 1);
    assert_eq!(summary.gaps.attachment_metadata_only.len(), 1);
    assert_eq!(summary.gaps.unknown_categories, vec!["POST_QUANTUM_KEY"]);
    assert!(summary.page_count >= 6);
}

#[test]
fn since_filters_before_decryption_and_rejects_bad_dates() {
    use op_paper::parse_since_cutoff;

    // Valid dates
    let (lbl, cutoff) = parse_since_cutoff("2026-01-01").unwrap();
    assert_eq!(lbl, "2026-01-01");
    assert_eq!(cutoff, "2026-01-01T00:00:00Z");

    // Invalid date -> exit code 2
    let bad = parse_since_cutoff("2026-13-45").expect_err("must reject invalid date");
    assert_eq!(bad.code, 2);

    // Future date -> 0 items, never calls stream_items, exits cleanly with None
    let provider = MockOpProvider::from_fixture();
    let mut args = default_args();
    args.since = Some("2099-01-01".to_string());

    // Note: items in synthetic_vault.json without updated_at are included conservatively;
    // item_login_001 has updated_at 2026-05-01 so it is excluded by 2099-01-01.
    let mut pdf_out = Vec::new();
    let mut stderr = Vec::new();
    let mut confirm = |_: &str| Ok(true);
    let summary = run_pipeline(
        &args,
        &provider,
        &test_hardening(),
        "stdout",
        &mut confirm,
        &mut pdf_out,
        &mut stderr,
    )
    .expect("should succeed")
    .expect("items without timestamps remain");
    assert_eq!(
        summary.processed_items, 6,
        "item_login_001 (2026-05-01) must be filtered out"
    );
}

#[test]
fn raw_item_handles_explicit_null_fields_from_op_cli() {
    let json = r#"{
        "id": "null_test_01",
        "title": null,
        "version": null,
        "vault": { "id": "v1", "name": null },
        "category": "LOGIN",
        "tags": null,
        "favorite": null,
        "created_at": null,
        "updated_at": null,
        "urls": null,
        "sections": null,
        "fields": [
            { "id": null, "type": "STRING", "label": null, "value": "alice", "totp": null, "section": null }
        ],
        "files": null
    }"#;
    let item: RawItem = serde_json::from_str(json).expect("null fields must deserialize cleanly");
    assert_eq!(item.id, "null_test_01");
    assert!(item.urls.is_empty());
    assert!(item.tags.is_empty());
    assert_eq!(item.fields.len(), 1);
}

#[cfg(unix)]
#[test]
fn cli_op_provider_recovers_and_reports_per_item_op_error() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!("op-paper-pem-err-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let shim_path = tmp_dir.join("fake-op");

    // Simulate `op` stopping/failing on line 2 with the exact PEM error, then succeeding on retry for line 3.
    let script = r#"#!/bin/sh
if [ "$1" = "item" ] && [ "$2" = "get" ]; then
  input=$(cat)
  if echo "$input" | grep -q '"i2"'; then
    echo '{"id":"i1","title":"One","vault":{"id":"v1","name":"Personal"},"category":"LOGIN","fields":[]}'
    echo '[ERROR] 2026/12/26 20:28:12 unable to process line 2: PEM block contains more than just private key' >&2
    exit 1
  else
    echo '{"id":"i3","title":"Three","vault":{"id":"v1","name":"Personal"},"category":"LOGIN","fields":[]}'
    exit 0
  fi
fi
echo "2.44.0"
"#;
    std::fs::write(&shim_path, script).unwrap();
    let mut perms = std::fs::metadata(&shim_path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&shim_path, perms).unwrap();

    let cli = CliOpProvider::with_binary(shim_path.to_str().unwrap());
    let three_items = vec![
        ItemSummary {
            id: "i1".into(),
            title: "One".into(),
            category: "LOGIN".into(),
            vault: VaultRef {
                id: "v1".into(),
                name: "Personal".into(),
            },
            tags: vec![],
            favorite: false,
            created_at: String::new(),
            updated_at: String::new(),
        },
        ItemSummary {
            id: "i2".into(),
            title: "Broken SSH Key".into(),
            category: "SSH_KEY".into(),
            vault: VaultRef {
                id: "v1".into(),
                name: "Personal".into(),
            },
            tags: vec![],
            favorite: false,
            created_at: String::new(),
            updated_at: String::new(),
        },
        ItemSummary {
            id: "i3".into(),
            title: "Three".into(),
            category: "LOGIN".into(),
            vault: VaultRef {
                id: "v1".into(),
                name: "Personal".into(),
            },
            tags: vec![],
            favorite: false,
            created_at: String::new(),
            updated_at: String::new(),
        },
    ];

    let mut got_ids = Vec::new();
    let failed = cli
        .stream_items(&three_items, None, &mut |raw| {
            got_ids.push(raw.id.clone());
            Ok(())
        })
        .expect("should recover past bad line and return failed item");

    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert_eq!(got_ids, vec!["i1", "i3"]);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0.title, "Broken SSH Key");
    assert!(
        failed[0]
            .1
            .contains("PEM block contains more than just private key")
    );
}

#[test]
fn booklet_imposition_order_is_exact() {
    use op_paper::render::pdf::booklet_side_pairs;

    // 7 logical pages -> 2 duplex sheets (4 PDF sides):
    // Sheet 1 Front: [blank (p8), p1], Sheet 1 Back: [p2, p7]
    // Sheet 2 Front: [p6, p3],         Sheet 2 Back: [p4, p5]
    assert_eq!(
        booklet_side_pairs(7),
        vec![
            (None, Some(0)),
            (Some(1), Some(6)),
            (Some(5), Some(2)),
            (Some(3), Some(4)),
        ]
    );

    // 8 logical pages -> 2 duplex sheets (4 PDF sides)
    assert_eq!(
        booklet_side_pairs(8),
        vec![
            (Some(7), Some(0)),
            (Some(1), Some(6)),
            (Some(5), Some(2)),
            (Some(3), Some(4)),
        ]
    );
}

#[cfg(unix)]
#[test]
fn cli_op_provider_detects_truncated_ndjson_stream() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!("op-paper-shim-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let shim_path = tmp_dir.join("fake-op");

    // Fake `op` that returns only 1 item when 2 were requested on stdin.
    let script = r#"#!/bin/sh
if [ "$1" = "item" ] && [ "$2" = "get" ]; then
  cat >/dev/null
  echo '{"id":"i1","title":"One","vault":{"id":"v1","name":"Personal"},"category":"LOGIN","fields":[]}'
  exit 0
fi
echo "2.30.0"
"#;
    std::fs::write(&shim_path, script).unwrap();
    let mut perms = std::fs::metadata(&shim_path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&shim_path, perms).unwrap();

    let cli = CliOpProvider::with_binary(shim_path.to_str().unwrap());
    let two_items = vec![
        ItemSummary {
            id: "i1".into(),
            title: "One".into(),
            category: "LOGIN".into(),
            vault: VaultRef {
                id: "v1".into(),
                name: "Personal".into(),
            },
            tags: vec![],
            favorite: false,
            created_at: String::new(),
            updated_at: String::new(),
        },
        ItemSummary {
            id: "i2".into(),
            title: "Two".into(),
            category: "LOGIN".into(),
            vault: VaultRef {
                id: "v1".into(),
                name: "Personal".into(),
            },
            tags: vec![],
            favorite: false,
            created_at: String::new(),
            updated_at: String::new(),
        },
    ];

    let err = cli
        .stream_items(&two_items, None, &mut |_| Ok(()))
        .expect_err("truncated stream must return StreamTruncated error");

    let _ = std::fs::remove_dir_all(&tmp_dir);

    match err {
        OpError::StreamTruncated { expected, received } => {
            assert_eq!(expected, 2);
            assert_eq!(received, 1);
        }
        other => panic!("expected StreamTruncated, got {other:?}"),
    }
}
