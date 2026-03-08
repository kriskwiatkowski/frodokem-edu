use frodo_kem::ekem;
use frodo_kem::kem;
use frodo_kem::params::Params;
use frodo_kem::rng::AesCtrDrbg;
use frodo_kem::{
    EFRODO640_AES, EFRODO640_SHAKE, EFRODO976_AES, EFRODO976_SHAKE, EFRODO1344_AES,
    EFRODO1344_SHAKE, FRODO640_AES, FRODO640_SHAKE, FRODO976_AES, FRODO976_SHAKE, FRODO1344_AES,
    FRODO1344_SHAKE,
};

#[derive(Debug)]
struct KatEntry {
    seed: [u8; 48],
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn parse_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_kat_file(path: &str, max_entries: usize) -> Vec<KatEntry> {
    let content =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Failed to read {}: {}", path, e));

    let mut entries = Vec::new();
    let mut seed = None;
    let mut pk = None;
    let mut sk = None;
    let mut ct = None;
    let mut ss = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            if let (Some(s), Some(p), Some(k), Some(c), Some(ss_val)) =
                (seed.take(), pk.take(), sk.take(), ct.take(), ss.take())
            {
                entries.push(KatEntry {
                    seed: s,
                    pk: p,
                    sk: k,
                    ct: c,
                    ss: ss_val,
                });
                if entries.len() >= max_entries {
                    break;
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("seed = ") {
            let bytes = parse_hex(rest);
            let mut arr = [0u8; 48];
            arr.copy_from_slice(&bytes);
            seed = Some(arr);
        } else if let Some(rest) = line.strip_prefix("pk = ") {
            pk = Some(parse_hex(rest));
        } else if let Some(rest) = line.strip_prefix("sk = ") {
            sk = Some(parse_hex(rest));
        } else if let Some(rest) = line.strip_prefix("ct = ") {
            ct = Some(parse_hex(rest));
        } else if let Some(rest) = line.strip_prefix("ss = ") {
            ss = Some(parse_hex(rest));
        }
    }
    // Capture last entry if not followed by blank line
    if let (Some(s), Some(p), Some(k), Some(c), Some(ss_val)) =
        (seed.take(), pk.take(), sk.take(), ct.take(), ss.take())
    {
        if entries.len() < max_entries {
            entries.push(KatEntry {
                seed: s,
                pk: p,
                sk: k,
                ct: c,
                ss: ss_val,
            });
        }
    }
    entries
}

fn run_frodo_kat(path: &str, params: &Params, max: usize) {
    let entries = parse_kat_file(path, max);
    assert!(!entries.is_empty(), "No KAT entries found in {}", path);

    for (idx, entry) in entries.iter().enumerate() {
        let mut rng = AesCtrDrbg::new(&entry.seed);

        let mut pk = vec![0u8; params.crypto_publickeybytes];
        let mut sk = vec![0u8; params.crypto_secretkeybytes];
        kem::keypair(&mut pk, &mut sk, params, &mut rng);

        assert_eq!(pk, entry.pk, "KAT[{}] pk mismatch in {}", idx, path);
        assert_eq!(sk, entry.sk, "KAT[{}] sk mismatch in {}", idx, path);

        let mut ct = vec![0u8; params.crypto_ciphertextbytes];
        let mut ss_enc = vec![0u8; params.crypto_bytes];
        kem::encaps(&mut ct, &mut ss_enc, &pk, params, &mut rng);

        assert_eq!(ct, entry.ct, "KAT[{}] ct mismatch in {}", idx, path);
        assert_eq!(
            ss_enc, entry.ss,
            "KAT[{}] ss (encaps) mismatch in {}",
            idx, path
        );

        let mut ss_dec = vec![0u8; params.crypto_bytes];
        kem::decaps(&mut ss_dec, &ct, &sk, params);

        assert_eq!(
            ss_dec, entry.ss,
            "KAT[{}] ss (decaps) mismatch in {}",
            idx, path
        );
    }
}

fn run_efrodo_kat(path: &str, params: &Params, max: usize) {
    let entries = parse_kat_file(path, max);
    assert!(!entries.is_empty(), "No KAT entries found in {}", path);

    for (idx, entry) in entries.iter().enumerate() {
        let mut rng = AesCtrDrbg::new(&entry.seed);

        let mut pk = vec![0u8; params.crypto_publickeybytes];
        let mut sk = vec![0u8; params.crypto_secretkeybytes];
        let mut ct = vec![0u8; params.crypto_ciphertextbytes];
        let mut ss_enc = vec![0u8; params.crypto_bytes];
        ekem::keypair_enc(&mut ct, &mut ss_enc, &mut pk, &mut sk, params, &mut rng);

        assert_eq!(pk, entry.pk, "KAT[{}] pk mismatch in {}", idx, path);
        assert_eq!(sk, entry.sk, "KAT[{}] sk mismatch in {}", idx, path);
        assert_eq!(ct, entry.ct, "KAT[{}] ct mismatch in {}", idx, path);
        assert_eq!(
            ss_enc, entry.ss,
            "KAT[{}] ss (keypair_enc) mismatch in {}",
            idx, path
        );

        let mut ss_dec = vec![0u8; params.crypto_bytes];
        ekem::decaps(&mut ss_dec, &ct, &sk, params);

        assert_eq!(
            ss_dec, entry.ss,
            "KAT[{}] ss (decaps) mismatch in {}",
            idx, path
        );
    }
}

const KAT_DIR_FRODO: &str = "/home/kris/repos/ams/frodo/PQCrypto-LWEKE/FrodoKEM/KAT";
const KAT_DIR_EFRODO: &str = "/home/kris/repos/ams/frodo/PQCrypto-LWEKE/eFrodoKEM/KAT";
const MAX_ENTRIES: usize = 5;

#[test]
fn kat_frodo640_aes() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_19888.rsp", KAT_DIR_FRODO),
        &FRODO640_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_frodo640_shake() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_19888_shake.rsp", KAT_DIR_FRODO),
        &FRODO640_SHAKE,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_frodo976_aes() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_31296.rsp", KAT_DIR_FRODO),
        &FRODO976_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_frodo976_shake() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_31296_shake.rsp", KAT_DIR_FRODO),
        &FRODO976_SHAKE,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_frodo1344_aes() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_43088.rsp", KAT_DIR_FRODO),
        &FRODO1344_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_frodo1344_shake() {
    run_frodo_kat(
        &format!("{}/PQCkemKAT_43088_shake.rsp", KAT_DIR_FRODO),
        &FRODO1344_SHAKE,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo640_aes() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_19888.rsp", KAT_DIR_EFRODO),
        &EFRODO640_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo640_shake() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_19888_shake.rsp", KAT_DIR_EFRODO),
        &EFRODO640_SHAKE,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo976_aes() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_31296.rsp", KAT_DIR_EFRODO),
        &EFRODO976_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo976_shake() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_31296_shake.rsp", KAT_DIR_EFRODO),
        &EFRODO976_SHAKE,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo1344_aes() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_43088.rsp", KAT_DIR_EFRODO),
        &EFRODO1344_AES,
        MAX_ENTRIES,
    );
}

#[test]
fn kat_efrodo1344_shake() {
    run_efrodo_kat(
        &format!("{}/PQCkemKAT_43088_shake.rsp", KAT_DIR_EFRODO),
        &EFRODO1344_SHAKE,
        MAX_ENTRIES,
    );
}
