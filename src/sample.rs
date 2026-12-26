use crate::op_client::{
    AccountInfo, ItemSummary, OpError, OpProvider, VaultRef, VaultSummary, WhoAmI,
};
use crate::schema::RawItem;

/// Offline `OpProvider` populated with rich artificial data covering every 1Password
/// item category and special field type (TOTP QR, passkey warning, 24-word BIP-39 grid,
/// OpenSSH private key, multi-page secure note, structured address, attachments, unknown type).
pub struct SampleOpProvider;

impl SampleOpProvider {
    fn raw_items() -> Vec<RawItem> {
        let mut long_note = String::from(
            "Emergency Runbook — Artificial Multi-Page Secure Note\n\n\
             This note intentionally spans multiple pages to verify clean line wrapping\n\
             and repeated '[Title — continued (Vault)]' continuation headers.\n\n",
        );
        for i in 1..=65 {
            long_note.push_str(&format!(
                "Step {i:02}: Verify cold-storage checksum 0O1lI-5S2Z-8B and confirm recovery media.\n"
            ));
        }

        let items_json = serde_json::json!([
            {
                "id": "smp_login_01",
                "title": "GitHub Main Account",
                "version": 7,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "LOGIN",
                "tags": ["dev", "critical"],
                "favorite": true,
                "urls": [
                    { "label": "website", "primary": true, "href": "https://github.com/login" },
                    { "label": "docs", "primary": false, "href": "https://docs.github.com" }
                ],
                "sections": [
                    { "id": "sec_rec", "label": "Recovery Codes" }
                ],
                "fields": [
                    { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "ada.lovelace@example.org" },
                    { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "0O1lI-5S2Z-8B-CorrectHorse!" },
                    {
                        "id": "totp",
                        "type": "OTP",
                        "label": "one-time password",
                        "value": "otpauth://totp/GitHub:ada?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60",
                        "totp": "12345678"
                    },
                    {
                        "id": "passkey",
                        "type": "PASSKEY",
                        "label": "Passkey",
                        "value": { "rp_id": "github.com", "user_name": "ada", "credential_id": "cred_sample_001" }
                    },
                    { "id": "rc1", "type": "CONCEALED", "label": "Code 1", "value": "a1b2c-3d4e5", "section": { "id": "sec_rec", "label": "Recovery Codes" } },
                    { "id": "rc2", "type": "CONCEALED", "label": "Code 2", "value": "f6g7h-8i9j0", "section": { "id": "sec_rec", "label": "Recovery Codes" } },
                    { "id": "ref_ssh", "type": "REFERENCE", "label": "SSH Key", "value": "smp_ssh_01" },
                    { "id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "Primary source-code account with hardware key + TOTP backup." }
                ]
            },
            {
                "id": "smp_card_01",
                "title": "Sample Platinum Visa",
                "version": 2,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "CREDIT_CARD",
                "tags": ["finance"],
                "favorite": true,
                "fields": [
                    { "id": "cardholder", "type": "STRING", "label": "cardholder name", "value": "Ada Lovelace" },
                    { "id": "type", "type": "CREDIT_CARD_TYPE", "label": "type", "value": "Visa" },
                    { "id": "ccnum", "type": "CREDIT_CARD_NUMBER", "label": "number", "value": "4111222233334444" },
                    { "id": "expiry", "type": "MONTH_YEAR", "label": "expiry date", "value": "202908" },
                    { "id": "cvv", "type": "CONCEALED", "label": "verification number", "value": "739" },
                    { "id": "pin", "type": "CONCEALED", "label": "PIN", "value": "4829" }
                ]
            },
            {
                "id": "smp_bank_01",
                "title": "Helvetia Checking Account",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "BANK_ACCOUNT",
                "tags": ["finance"],
                "fields": [
                    { "id": "bankName", "type": "STRING", "label": "bank name", "value": "Helvetia Sample Bank AG" },
                    { "id": "accountType", "type": "MENU", "label": "type", "value": "Checking" },
                    { "id": "iban", "type": "CONCEALED", "label": "IBAN", "value": "CH93 0076 2011 6238 5295 7" },
                    { "id": "swift", "type": "STRING", "label": "SWIFT / BIC", "value": "HELVCHZZXXX" },
                    { "id": "pin", "type": "CONCEALED", "label": "telephone PIN", "value": "9104" }
                ]
            },
            {
                "id": "smp_crypto_01",
                "title": "Cold Hardware Wallet (24-word)",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "CRYPTO_WALLET",
                "tags": ["cold-storage"],
                "favorite": true,
                "fields": [
                    {
                        "id": "seed",
                        "type": "CONCEALED",
                        "label": "recovery phrase",
                        "value": "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual"
                    },
                    { "id": "wallet_addr", "type": "STRING", "label": "wallet address", "value": "bc1qsample0000000000000000000000000" },
                    { "id": "passphrase", "type": "CONCEALED", "label": "passphrase", "value": "optional-25th-word-sample" }
                ]
            },
            {
                "id": "smp_identity_01",
                "title": "Ada Lovelace — Identity",
                "version": 3,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "IDENTITY",
                "fields": [
                    { "id": "firstname", "type": "STRING", "label": "first name", "value": "Ada" },
                    { "id": "lastname", "type": "STRING", "label": "last name", "value": "Lovelace" },
                    { "id": "birthdate", "type": "DATE", "label": "birth date", "value": "642643200" },
                    {
                        "id": "address",
                        "type": "ADDRESS",
                        "label": "address",
                        "value": { "street": "Bahnhofstrasse 42", "city": "Zürich", "state": "ZH", "zip": "8001", "country": "Switzerland" }
                    },
                    { "id": "email", "type": "EMAIL", "label": "email", "value": "ada@example.org" },
                    { "id": "phone", "type": "PHONE", "label": "phone", "value": "+41 44 555 01 23" }
                ]
            },
            {
                "id": "smp_passport_01",
                "title": "Swiss Passport (Sample)",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "PASSPORT",
                "fields": [
                    { "id": "country", "type": "STRING", "label": "issuing country", "value": "Switzerland" },
                    { "id": "number", "type": "CONCEALED", "label": "number", "value": "X00123456" },
                    { "id": "fullname", "type": "STRING", "label": "full name", "value": "Ada Lovelace" },
                    { "id": "expiry", "type": "DATE", "label": "expiry date", "value": "1903996800" }
                ]
            },
            {
                "id": "smp_dl_01",
                "title": "Driver License",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "DRIVER_LICENSE",
                "fields": [
                    { "id": "fullname", "type": "STRING", "label": "full name", "value": "Ada Lovelace" },
                    { "id": "number", "type": "CONCEALED", "label": "number", "value": "DL-99887766" },
                    { "id": "class", "type": "STRING", "label": "license class", "value": "B" }
                ]
            },
            {
                "id": "smp_ssn_01",
                "title": "Social Security / AHV Number",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "SOCIAL_SECURITY_NUMBER",
                "fields": [
                    { "id": "name", "type": "STRING", "label": "name", "value": "Ada Lovelace" },
                    { "id": "number", "type": "CONCEALED", "label": "number", "value": "756.1234.5678.97" }
                ]
            },
            {
                "id": "smp_medical_01",
                "title": "Health Insurance & Blood Type",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "MEDICAL_RECORD",
                "fields": [
                    { "id": "provider", "type": "STRING", "label": "healthcare professional", "value": "Dr. Sample Clinic" },
                    { "id": "blood_type", "type": "STRING", "label": "blood type", "value": "O+" },
                    { "id": "policy", "type": "CONCEALED", "label": "policy number", "value": "MED-0049182" }
                ]
            },
            {
                "id": "smp_member_01",
                "title": "Alpine Club Membership",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "MEMBERSHIP",
                "fields": [
                    { "id": "org", "type": "STRING", "label": "group", "value": "SAC / CAS" },
                    { "id": "member_id", "type": "STRING", "label": "member ID", "value": "SAC-20491" },
                    { "id": "pin", "type": "CONCEALED", "label": "PIN", "value": "1928" }
                ]
            },
            {
                "id": "smp_outdoor_01",
                "title": "Cantonal Fishing License",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "OUTDOOR_LICENSE",
                "fields": [
                    { "id": "name", "type": "STRING", "label": "full name", "value": "Ada Lovelace" },
                    { "id": "license_id", "type": "STRING", "label": "license number", "value": "ZH-FISH-4410" }
                ]
            },
            {
                "id": "smp_reward_01",
                "title": "Miles & More Frequent Flyer",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "REWARD_PROGRAM",
                "fields": [
                    { "id": "company", "type": "STRING", "label": "company name", "value": "Lufthansa / SWISS" },
                    { "id": "member_id", "type": "STRING", "label": "membership number", "value": "9920 1234 5678 901" },
                    { "id": "pin", "type": "CONCEALED", "label": "PIN", "value": "7410" }
                ]
            },
            {
                "id": "smp_license_01",
                "title": "BetterDisplay Pro License",
                "version": 2,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "SOFTWARE_LICENSE",
                "tags": ["macos"],
                "fields": [
                    { "id": "version", "type": "STRING", "label": "version", "value": "3.x Pro" },
                    { "id": "reg_code", "type": "CONCEALED", "label": "license key", "value": "BDSP-0O1l-I5S2-Z8B9-SAMPLE" },
                    { "id": "reg_name", "type": "STRING", "label": "licensed to", "value": "Ada Lovelace" },
                    { "id": "reg_email", "type": "EMAIL", "label": "registered email", "value": "ada@example.org" },
                    { "id": "order_num", "type": "STRING", "label": "order number", "value": "ORD-2026-88412" }
                ]
            },
            {
                "id": "smp_wifi_01",
                "title": "Home Mesh Wi-Fi Router",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "WIRELESS_ROUTER",
                "fields": [
                    { "id": "ssid", "type": "STRING", "label": "network name", "value": "HomeNet-5GHz" },
                    { "id": "wifi_pass", "type": "CONCEALED", "label": "wireless network password", "value": "Wifi-0O1lI-SamplePass!" },
                    { "id": "admin_pass", "type": "CONCEALED", "label": "base station password", "value": "Admin-Router-9988!" },
                    { "id": "security", "type": "MENU", "label": "wireless security", "value": "WPA3 Personal" }
                ]
            },
            {
                "id": "smp_email_01",
                "title": "Fastmail IMAP/SMTP Account",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "EMAIL_ACCOUNT",
                "fields": [
                    { "id": "username", "type": "STRING", "label": "username", "value": "ada@fastmail.example" },
                    { "id": "password", "type": "CONCEALED", "label": "app password", "value": "abcd-efgh-ijkl-mnop" },
                    { "id": "server", "type": "STRING", "label": "IMAP server", "value": "imap.fastmail.com:993" }
                ]
            },
            {
                "id": "smp_pw_01",
                "title": "FileVault Disk Recovery Key",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "PASSWORD",
                "fields": [
                    { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "FV2K-9X0O-1lI5-S2Z8-B4M7-Q9W1" }
                ]
            },
            {
                "id": "smp_doc_01",
                "title": "Notarized Property Deed",
                "version": 1,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "DOCUMENT",
                "fields": [
                    { "id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "Original PDF stored in vault; verify SHA-256 against offline archive drive." }
                ],
                "files": [
                    { "id": "file_deed_01", "name": "property-deed-2026.pdf", "size": 512048, "content_path": "/v1/sample" }
                ]
            },
            {
                "id": "smp_note_01",
                "title": "Disaster Recovery Runbook (Multi-Page)",
                "version": 4,
                "vault": { "id": "smp_v_personal", "name": "Personal" },
                "category": "SECURE_NOTE",
                "fields": [
                    { "id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": long_note }
                ]
            },
            {
                "id": "smp_ssh_01",
                "title": "Production Bastion Ed25519 Key",
                "version": 1,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "SSH_KEY",
                "tags": ["ssh", "prod"],
                "fields": [
                    { "id": "public_key", "type": "STRING", "label": "public key", "value": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISampleArtificialPublicKeyOnly0000 ada@bastion" },
                    { "id": "fingerprint", "type": "STRING", "label": "fingerprint", "value": "SHA256:SampleArtificialFingerprint0O1lI" },
                    {
                        "id": "private_key",
                        "type": "SSHKEY",
                        "label": "private key",
                        "value": "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEISampleArtificialPkcs8Material00000000000000\n-----END PRIVATE KEY-----",
                        "ssh_formats": {
                            "openssh": {
                                "value": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nSampleArtificialOpenSshKeyMaterialLine2NotARealKey00000000000000000000\nSampleArtificialOpenSshKeyMaterialLine3NotARealKey00000000000000000000\n-----END OPENSSH PRIVATE KEY-----"
                            }
                        }
                    }
                ]
            },
            {
                "id": "smp_api_01",
                "title": "Cloudflare DNS API Token",
                "version": 2,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "API_CREDENTIAL",
                "fields": [
                    { "id": "credential", "type": "CONCEALED", "label": "credential", "value": "cf_sample_0O1lI5S2Z8B_ArtificialToken99" },
                    { "id": "type", "type": "MENU", "label": "type", "value": "Bearer Token" },
                    { "id": "hostname", "type": "STRING", "label": "hostname", "value": "api.cloudflare.com" }
                ]
            },
            {
                "id": "smp_server_01",
                "title": "eu-central-1 Bastion Host",
                "version": 1,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "SERVER",
                "fields": [
                    { "id": "url", "type": "STRING", "label": "URL", "value": "bastion.internal.example (10.20.30.40)" },
                    { "id": "username", "type": "STRING", "label": "username", "value": "ops-admin" },
                    { "id": "password", "type": "CONCEALED", "label": "password", "value": "Srv-Root-0O1lI-Sample!" }
                ]
            },
            {
                "id": "smp_db_01",
                "title": "Analytics Primary Postgres",
                "version": 1,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "DATABASE",
                "fields": [
                    { "id": "type", "type": "MENU", "label": "type", "value": "PostgreSQL" },
                    { "id": "hostname", "type": "STRING", "label": "server", "value": "pg-primary.internal.example" },
                    { "id": "port", "type": "STRING", "label": "port", "value": "5432" },
                    { "id": "database", "type": "STRING", "label": "database", "value": "analytics_prod" },
                    { "id": "username", "type": "STRING", "label": "username", "value": "db_readonly" },
                    { "id": "password", "type": "CONCEALED", "label": "password", "value": "Pg-Sample-Pass-0O1lI!" }
                ]
            },
            {
                "id": "smp_custom_01",
                "title": "Custom Safe Combination",
                "version": 1,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "CUSTOM",
                "fields": [
                    { "id": "location", "type": "STRING", "label": "Location", "value": "Basement Fireproof Safe" },
                    { "id": "combo", "type": "CONCEALED", "label": "Dial Sequence", "value": "L-24 / R-08 / L-41" }
                ]
            },
            {
                "id": "smp_future_01",
                "title": "Future Unknown Category Example",
                "version": 1,
                "vault": { "id": "smp_v_infra", "name": "Work & Infra" },
                "category": "POST_QUANTUM_KEY",
                "fields": [
                    { "id": "lattice", "type": "QUANTUM_LATTICE", "label": "Lattice Seed", "value": "PQ-MLKEM-1024-SAMPLE" }
                ]
            }
        ]);

        serde_json::from_value(items_json).expect("built-in sample fixtures must deserialize")
    }
}

impl OpProvider for SampleOpProvider {
    fn version(&self) -> Result<String, OpError> {
        Ok("2.44.0 (sample)".to_string())
    }

    fn list_accounts(&self) -> Result<Vec<AccountInfo>, OpError> {
        Ok(vec![AccountInfo {
            url: "https://sample.1password.invalid".to_string(),
            email: "sample@example.org".to_string(),
            user_uuid: "SAMPLE_USER".to_string(),
            account_uuid: "SAMPLE_ACCT".to_string(),
            shorthand: "sample".to_string(),
        }])
    }

    fn whoami(&self, _account: Option<&str>) -> Result<WhoAmI, OpError> {
        Ok(WhoAmI {
            url: "https://sample.1password.invalid".to_string(),
            email: "sample@example.org".to_string(),
            user_uuid: "SAMPLE_USER".to_string(),
            account_uuid: "SAMPLE_ACCT".to_string(),
        })
    }

    fn list_vaults(&self, _account: Option<&str>) -> Result<Vec<VaultSummary>, OpError> {
        Ok(vec![
            VaultSummary {
                id: "smp_v_personal".to_string(),
                name: "Personal".to_string(),
                items: 18,
            },
            VaultSummary {
                id: "smp_v_infra".to_string(),
                name: "Work & Infra".to_string(),
                items: 6,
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
        Ok(Self::raw_items()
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
        let wanted: std::collections::HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        for raw in Self::raw_items() {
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
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(format!("artificial-sample-attachment:{file_id}").as_bytes());
        Ok(crate::op_client::cli::hex_encode(&digest))
    }
}
