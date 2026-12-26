use op_paper::cli::{CliArgs, PaperArg};
use op_paper::op_client::{
    AccountInfo, ItemSummary, OpError, OpProvider, VaultRef, VaultSummary, WhoAmI,
};
use op_paper::schema::RawItem;
use op_paper::security::HardeningStatus;
use op_paper::security::locked_mem::LockedSecret;
use op_paper::{check_output_safety, run_pipeline, security};
use std::path::PathBuf;

#[test]
fn locked_secret_redacts_debug_output() {
    let secret = LockedSecret::new("CANARY_SUPER_SECRET_12345".to_string());
    let debug_str = format!("{secret:?}");
    assert!(!debug_str.contains("CANARY_SUPER_SECRET_12345"));
    assert!(debug_str.contains("REDACTED"));
    assert_eq!(secret.expose(), "CANARY_SUPER_SECRET_12345");
}

#[test]
fn stderr_never_leaks_canary_secrets() {
    struct CanaryProvider;
    impl OpProvider for CanaryProvider {
        fn version(&self) -> Result<String, OpError> {
            Ok("2.30.0".into())
        }
        fn list_accounts(&self) -> Result<Vec<AccountInfo>, OpError> {
            Ok(vec![])
        }
        fn whoami(&self, _: Option<&str>) -> Result<WhoAmI, OpError> {
            Ok(WhoAmI {
                url: "https://my.1password.com".into(),
                email: "alice@example.org".into(),
                user_uuid: "U1".into(),
                account_uuid: "A1".into(),
            })
        }
        fn list_vaults(&self, _: Option<&str>) -> Result<Vec<VaultSummary>, OpError> {
            Ok(vec![VaultSummary {
                id: "vault_personal".into(),
                name: "Personal".into(),
                items: 1,
            }])
        }
        fn list_items(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
            _: &[String],
        ) -> Result<Vec<ItemSummary>, OpError> {
            Ok(vec![ItemSummary {
                id: "item_login_001".into(),
                title: "GitHub".into(),
                category: "LOGIN".into(),
                vault: VaultRef {
                    id: "vault_personal".into(),
                    name: "Personal".into(),
                },
                tags: vec![],
                favorite: false,
                created_at: String::new(),
                updated_at: String::new(),
            }])
        }
        fn stream_items(
            &self,
            _: &[ItemSummary],
            _: Option<&str>,
            on_item: &mut dyn FnMut(RawItem) -> Result<(), OpError>,
        ) -> Result<Vec<(ItemSummary, String)>, OpError> {
            let items: Vec<RawItem> =
                serde_json::from_str(include_str!("fixtures/synthetic_vault.json")).unwrap();
            on_item(items.into_iter().next().unwrap())?;
            Ok(Vec::new())
        }
        fn hash_attachment(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: Option<&str>,
        ) -> Result<String, OpError> {
            Ok(String::new())
        }
    }

    let args = CliArgs {
        output: None,
        allow_disk_output: false,
        paper: PaperArg::A4,
        two_up: false,
        duplex: false,
        booklet: false,
        account: None,
        vaults: vec![],
        exclude_vaults: vec![],
        tags: vec![],
        include_archive: false,
        since: None,
        hash_attachments: false,
        strict_mlock: false,
        yes: true,
        dry_run: false,
        preview: false,
        sample: false,
    };

    let hardening = HardeningStatus {
        core_dumps_disabled: true,
        dumpable_disabled: true,
        mlock_available: true,
        warnings: vec![],
    };

    let mut pdf_out = Vec::new();
    let mut stderr = Vec::new();
    let mut confirm = |_: &str| Ok(true);

    run_pipeline(
        &args,
        &CanaryProvider,
        &hardening,
        "stdout",
        &mut confirm,
        &mut pdf_out,
        &mut stderr,
    )
    .expect("pipeline should succeed");

    let stderr_str = String::from_utf8_lossy(&stderr);
    assert!(
        !stderr_str.contains("CANARY_SECRET_LOGIN_0O1lI5S2Z8B"),
        "password leaked to stderr!"
    );
    assert!(
        !stderr_str.contains("CANARY_BACKUP_CODE_4421"),
        "backup code leaked to stderr!"
    );
    assert!(
        !stderr_str.contains("JBSWY3DPEHPK3PXP"),
        "TOTP seed leaked to stderr!"
    );
}

#[test]
fn output_guard_refuses_tty_and_persistent_disk() {
    let mut args = CliArgs {
        output: None,
        allow_disk_output: false,
        paper: PaperArg::Letter,
        two_up: false,
        duplex: false,
        booklet: false,
        account: None,
        vaults: vec![],
        exclude_vaults: vec![],
        tags: vec![],
        include_archive: false,
        since: None,
        hash_attachments: false,
        strict_mlock: false,
        yes: true,
        dry_run: false,
        preview: false,
        sample: false,
    };

    // stdout is TTY -> refuse with exit code 2
    let tty_err = check_output_safety(&args, true).expect_err("must refuse TTY stdout");
    assert_eq!(tty_err.code, 2);

    // stdout piped -> allowed
    assert_eq!(check_output_safety(&args, false).unwrap(), "stdout");

    // persistent disk without --allow-disk-output -> refuse with exit code 2
    args.output = Some(PathBuf::from(
        "/Users/vincent/git/op-paper/should-not-write.pdf",
    ));
    let disk_err = check_output_safety(&args, false).expect_err("must refuse persistent disk");
    assert_eq!(disk_err.code, 2);

    // persistent disk WITH --allow-disk-output -> allowed
    args.allow_disk_output = true;
    assert!(check_output_safety(&args, false).is_ok());

    // persistent disk WITH --preview (no --allow-disk-output) -> allowed because zero secrets
    args.allow_disk_output = false;
    args.preview = true;
    assert!(check_output_safety(&args, false).is_ok());

    // persistent disk WITH --sample (no --allow-disk-output) -> allowed because artificial data
    args.preview = false;
    args.sample = true;
    assert!(check_output_safety(&args, false).is_ok());
}

#[test]
fn process_hardening_disables_core_dumps() {
    let status = security::harden_process();
    #[cfg(any(unix, windows))]
    assert!(status.core_dumps_disabled);
}
