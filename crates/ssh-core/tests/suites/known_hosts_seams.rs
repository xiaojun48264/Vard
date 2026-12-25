use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use ssh_core::known_hosts::{
    KnownHostStatus, append_known_host, check_known_host, pubkey_fingerprint, replace_known_host,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-ssh-kh-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join(".ssh").join("known_hosts")
}

fn gen_ed25519_pubkey() -> PublicKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .expect("generate ed25519 key")
        .public_key()
        .clone()
}

#[test]
fn known_hosts_tofu_append_match_mismatch_and_replace_preserve_unrelated_entries() {
    let path = temp_known_hosts_path("tofu-replace");
    let key_a = gen_ed25519_pubkey();
    let key_b = gen_ed25519_pubkey();
    let key_other = gen_ed25519_pubkey();

    let fp_a = pubkey_fingerprint(&key_a);
    let fp_b = pubkey_fingerprint(&key_b);
    assert!(
        fp_a.starts_with("SHA256:"),
        "expected SHA256 fingerprint, got {fp_a}"
    );
    assert_eq!(fp_a, key_a.fingerprint(HashAlg::Sha256).to_string());

    // 1. Missing file -> Unknown
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_a, &path).expect("check unknown"),
        KnownHostStatus::Unknown {
            fingerprint: fp_a.clone(),
        }
    );

    // Seed an unrelated host + comment first, plus a multi-host line.
    append_known_host("other.internal", 22, &key_other, &path).expect("append other");
    let existing = fs::read_to_string(&path).expect("read seeded");
    fs::write(
        &path,
        format!(
            "# Vard test comment\n{existing}alpha.example,beta.example {}\n",
            key_a.to_openssh().expect("openssh")
        ),
    )
    .expect("write comment and multi-host");

    // 2. Append non-22 host via TOFU -> Match
    append_known_host("127.0.0.1", 2222, &key_a, &path).expect("append tofu");
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_a, &path).expect("check matched"),
        KnownHostStatus::Match
    );

    // 3. Presenting rotated key_b -> Mismatch with expected/actual fingerprints
    let mismatch = check_known_host("127.0.0.1", 2222, &key_b, &path).expect("check mismatch");
    assert!(
        matches!(
            mismatch,
            KnownHostStatus::Mismatch {
                ref expected,
                ref actual,
                ..
            } if expected == &fp_a && actual == &fp_b
        ),
        "expected Mismatch with fp_a/fp_b, got {mismatch:?}"
    );

    // 4. Explicit replace updates 127.0.0.1:2222 while preserving comments & other.internal
    replace_known_host("127.0.0.1", 2222, &key_b, &path).expect("replace key");
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_b, &path).expect("check replaced"),
        KnownHostStatus::Match
    );
    assert_eq!(
        check_known_host("other.internal", 22, &key_other, &path).expect("other preserved"),
        KnownHostStatus::Match
    );

    // 5. Replacing one host from a comma-separated line preserves the sibling host
    replace_known_host("alpha.example", 22, &key_b, &path).expect("replace alpha");
    assert_eq!(
        check_known_host("alpha.example", 22, &key_b, &path).expect("alpha updated"),
        KnownHostStatus::Match
    );
    assert_eq!(
        check_known_host("beta.example", 22, &key_a, &path).expect("beta preserved"),
        KnownHostStatus::Match
    );

    let contents = fs::read_to_string(&path).expect("read final known_hosts");
    assert!(
        contents.contains("# Vard test comment"),
        "expected comments to be preserved in known_hosts"
    );

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn known_hosts_matches_hashed_openssh_host_entries() {
    let path = temp_known_hosts_path("hashed");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    // Standard OpenSSH HMAC-SHA1 hashed entry for `example.com` (from russh known_hosts test vector).
    fs::write(
        &path,
        "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF\n",
    )
    .expect("write hashed known_hosts");

    let recorded = russh::keys::parse_public_key_base64(
        "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF",
    )
    .expect("parse recorded key");
    let other = gen_ed25519_pubkey();

    assert_eq!(
        check_known_host("example.com", 22, &recorded, &path).expect("match hashed"),
        KnownHostStatus::Match
    );
    assert!(matches!(
        check_known_host("example.com", 22, &other, &path).expect("mismatch hashed"),
        KnownHostStatus::Mismatch { .. }
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn known_hosts_rejects_revoked_host_key_even_when_plain_entry_exists() {
    let path = temp_known_hosts_path("revoked");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    let revoked_key = gen_ed25519_pubkey();
    let other_key = gen_ed25519_pubkey();
    let revoked_fp = pubkey_fingerprint(&revoked_key);

    // Even if a plain entry exists BEFORE the @revoked entry, @revoked must reject the key.
    let contents = format!(
        "prod.example {}\n@revoked prod.example {}\n",
        revoked_key.to_openssh().expect("openssh"),
        revoked_key.to_openssh().expect("openssh"),
    );
    fs::write(&path, contents).expect("write revoked known_hosts");

    assert_eq!(
        check_known_host("prod.example", 22, &revoked_key, &path).expect("check revoked"),
        KnownHostStatus::Revoked {
            fingerprint: revoked_fp.clone(),
            line: 2,
        }
    );

    // A revoked-only entry for key_a must reject key_a, and treat an unrelated key_b as Unknown.
    fs::write(
        &path,
        format!(
            "@revoked [10.0.0.5]:2222 {}\n",
            revoked_key.to_openssh().expect("openssh")
        ),
    )
    .expect("write revoked-only known_hosts");
    assert_eq!(
        check_known_host("10.0.0.5", 2222, &revoked_key, &path).expect("check revoked-only"),
        KnownHostStatus::Revoked {
            fingerprint: revoked_fp,
            line: 1,
        }
    );
    assert_eq!(
        check_known_host("10.0.0.5", 2222, &other_key, &path).expect("check non-revoked key"),
        KnownHostStatus::Unknown {
            fingerprint: pubkey_fingerprint(&other_key),
        }
    );

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn replace_known_host_preserves_revoked_and_cert_authority_lines_untouched() {
    let path = temp_known_hosts_path("preserve-markers");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    let revoked_key = gen_ed25519_pubkey();
    let ca_key = gen_ed25519_pubkey();
    let old_key = gen_ed25519_pubkey();
    let new_key = gen_ed25519_pubkey();

    let revoked_line = format!(
        "@revoked prod.example {}",
        revoked_key.to_openssh().expect("openssh")
    );
    let ca_line = format!(
        "@cert-authority prod.example {}",
        ca_key.to_openssh().expect("openssh")
    );
    let old_line = format!("prod.example {}", old_key.to_openssh().expect("openssh"));

    fs::write(&path, format!("{revoked_line}\n{ca_line}\n{old_line}\n"))
        .expect("write marked known_hosts");

    replace_known_host("prod.example", 22, &new_key, &path).expect("replace known_host");

    let after = fs::read_to_string(&path).expect("read replaced known_hosts");
    assert!(
        after.lines().any(|l| l == revoked_line),
        "replace_known_host must preserve @revoked line untouched:\n{after}"
    );
    assert!(
        after.lines().any(|l| l == ca_line),
        "replace_known_host must preserve @cert-authority line untouched:\n{after}"
    );
    assert!(
        !after.lines().any(|l| l == old_line),
        "old plain host key line should be replaced:\n{after}"
    );
    assert_eq!(
        check_known_host("prod.example", 22, &new_key, &path).expect("check new key"),
        KnownHostStatus::Match
    );
    assert!(matches!(
        check_known_host("prod.example", 22, &revoked_key, &path).expect("check revoked key"),
        KnownHostStatus::Revoked { .. }
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}
