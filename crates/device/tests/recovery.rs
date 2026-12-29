//! The phrase recovery key: BIP39 (24 words, no passphrase) → SLIP-0010 nist256p1 at
//! `m/2026'/0'`.

use pdsswarm_core::crypto::{sign_checked, KeyAlg, SigningKey};
use pdsswarm_device::recovery::{
    confirm_words, slip10, PhraseKey, RecoveryError, RecoveryKey, SoftRecovery, PHRASE_PATH,
};
use pdsswarm_device::tty::{ScriptedTty, Tty};

const H: u32 = 1 << 31;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// (path, chain code, private key), from SLIP-0010's published nist256p1 vectors.
type Chain = (&'static [u32], &'static str, &'static str);

fn check(seed: &str, chains: &[Chain]) {
    for (path, chain, private) in chains {
        let (k, c) = slip10::derive(&hex(seed), path);
        assert_eq!(hex(private), k.to_vec(), "private at {path:?}");
        assert_eq!(hex(chain), c.to_vec(), "chain code at {path:?}");
    }
}

#[test]
fn slip10_nist256p1_official_vectors() {
    // Test vector 1 for nist256p1.
    check(
        "000102030405060708090a0b0c0d0e0f",
        &[
            (
                &[],
                "beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea",
                "612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2",
            ),
            (
                &[H],
                "3460cea53e6a6bb5fb391eeef3237ffd8724bf0a40e94943c98b83825342ee11",
                "6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c",
            ),
            (
                &[H, 1],
                "4187afff1aafa8445010097fb99d23aee9f599450c7bd140b6826ac22ba21d0c",
                "284e9d38d07d21e4e281b645089a94f4cf5a5a81369acf151a1c3a57f18b2129",
            ),
            (
                &[H, 1, 2 | H],
                "98c7514f562e64e74170cc3cf304ee1ce54d6b6da4f880f313e8204c2a185318",
                "694596e8a54f252c960eb771a3c41e7e32496d03b954aeb90f61635b8e092aa7",
            ),
            (
                &[H, 1, 2 | H, 2],
                "ba96f776a5c3907d7fd48bde5620ee374d4acfd540378476019eab70790c63a0",
                "5996c37fd3dd2679039b23ed6f70b506c6b56b3cb5e424681fb0fa64caf82aaa",
            ),
            (
                &[H, 1, 2 | H, 2, 1_000_000_000],
                "b9b7b82d326bb9cb5b5b121066feea4eb93d5241103c9e7a18aad40f1dde8059",
                "21c4f269ef0a5fd1badf47eeacebeeaa3de22eb8e5b0adcd0f27dd99d34d0119",
            ),
        ],
    );
    // Test vector 2 for nist256p1.
    check(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        &[
            (
                &[],
                "96cd4465a9644e31528eda3592aa35eb39a9527769ce1855beafc1b81055e75d",
                "eaa31c2e46ca2962227cf21d73a7ef0ce8b31c756897521eb6c7b39796633357",
            ),
            (
                &[0],
                "84e9c258bb8557a40e0d041115b376dd55eda99c0042ce29e81ebe4efed9b86a",
                "d7d065f63a62624888500cdb4f88b6d59c2927fee9e6d0cdff9cad555884df6e",
            ),
            (
                &[0, 2_147_483_647 | H],
                "f235b2bc5c04606ca9c30027a84f353acf4e4683edbd11f635d0dcc1cd106ea6",
                "96d2ec9316746a75e7793684ed01e3d51194d81a42a3276858a5b7376d4b94b9",
            ),
            (
                &[0, 2_147_483_647 | H, 1],
                "7c0b833106235e452eba79d2bdd58d4086e663bc8cc55e9773d2b5eeda313f3b",
                "974f9096ea6873a915910e82b29d7c338542ccde39d2064d1cc228f371542bbc",
            ),
            (
                &[0, 2_147_483_647 | H, 1, 2_147_483_646 | H],
                "5794e616eadaf33413aa309318a26ee0fd5163b70466de7a4512fd4b1a5c9e6a",
                "da29649bbfaff095cd43819eda9a7be74236539a29094cd8336b07ed8d4eff63",
            ),
            (
                &[0, 2_147_483_647 | H, 1, 2_147_483_646 | H, 2],
                "3bfb29ee8ac4484f09db09c2079b520ea5616df7820f071a20320366fbe226a7",
                "bb0a77ba01cc31d77205d51d08bd313b979a71ef4de9b062f8958297e746bd67",
            ),
        ],
    );
}

#[test]
fn slip10_nist256p1_retry_vectors() {
    // Test derivation retry for nist256p1 (the child at 33941 needs a second hash).
    check(
        "000102030405060708090a0b0c0d0e0f",
        &[
            (
                &[28578 | H],
                "e94c8ebe30c2250a14713212f6449b20f3329105ea15b652ca5bdfc68f6c65c2",
                "06f0db126f023755d0b8d86d4591718a5210dd8d024e3e14b6159d63f53aa669",
            ),
            (
                &[28578 | H, 33941],
                "9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071",
                "092154eed4af83e078ff9b84322015aefe5769e31270f62c3f66c33888335f3a",
            ),
        ],
    );
    // Test seed retry for nist256p1 (the master needs a second hash).
    check(
        "a7305bc8df8d0951f0cb224c0e95d7707cbdf2c6ce7e8d481fec69c7ff5e9446",
        &[(
            &[],
            "7762f9729fed06121fd13f326884c82f59aa95c57ac492ce8c9654e60efd130c",
            "3b8c18469a4634517d6d0b65448f8e6c62091b45540a1743c5846be55d47d88f",
        )],
    );
}

fn abandon_art() -> String {
    let mut w = vec!["abandon"; 23];
    w.push("art");
    w.join(" ")
}

/// Cross-checked with an independent Python implementation (PBKDF2-HMAC-SHA512 seed,
/// SLIP-0010 nist256p1, pure-Python P-256): see the ledger, Task 3. This pins the path:
/// it must never change once accounts exist.
const ABANDON_ART_DID_KEY: &str = "did:key:zDnaegbsR3uGBSwLPuo6yYK68ATgMJjG1MHXM82Gjij412RDr";

#[test]
fn phrase_vector() {
    assert_eq!(PHRASE_PATH, [2026 | H, H]);
    let k = PhraseKey::from_phrase(&abandon_art()).unwrap();
    assert_eq!(k.did_key(), ABANDON_ART_DID_KEY);
    // It signs, P-256, and the signature verifies under the did:key.
    let s = k.signer();
    assert_eq!(s.public().alg(), KeyAlg::P256);
    let sig = sign_checked(&*s, b"plc op").unwrap();
    pdsswarm_core::crypto::PublicKey::from_did_key(ABANDON_ART_DID_KEY)
        .unwrap()
        .verify(b"plc op", &sig)
        .unwrap();
}

#[test]
fn phrase_normalises() {
    let base = abandon_art();
    let variants = [
        format!("  {base}  "),
        base.to_uppercase(),
        base.replace(' ', "\n"),
        base.replace(' ', " \t  "),
        // Fullwidth letters become ASCII under NFKD.
        base.replace("art", "\u{ff41}\u{ff52}\u{ff54}"),
    ];
    for v in variants {
        assert_eq!(
            PhraseKey::from_phrase(&v).unwrap().did_key(),
            ABANDON_ART_DID_KEY,
            "{v:?}"
        );
    }
}

#[test]
fn bad_checksum_rejected() {
    let phrase = vec!["abandon"; 24].join(" ");
    assert!(matches!(
        PhraseKey::from_phrase(&phrase),
        Err(RecoveryError::BadPhrase(_))
    ));
    // An unknown word.
    let phrase = abandon_art().replace("art", "arts");
    assert!(matches!(
        PhraseKey::from_phrase(&phrase),
        Err(RecoveryError::BadPhrase(_))
    ));
    assert!(matches!(
        PhraseKey::from_phrase(""),
        Err(RecoveryError::BadPhrase(_))
    ));
}

#[test]
fn twelve_words_rejected() {
    // A valid 12-word phrase is still not a pdsswarm recovery phrase.
    let mut w = vec!["abandon"; 11];
    w.push("about");
    assert!(matches!(
        PhraseKey::from_phrase(&w.join(" ")),
        Err(RecoveryError::BadPhrase(_))
    ));
    // Nor is 25 words.
    let long = format!("{} abandon", abandon_art());
    assert!(matches!(
        PhraseKey::from_phrase(&long),
        Err(RecoveryError::BadPhrase(_))
    ));
}

#[test]
fn generate_round_trips() {
    let (k, phrase) = PhraseKey::generate();
    let words: Vec<&str> = phrase.split(' ').collect();
    assert_eq!(words.len(), 24);
    assert_eq!(
        PhraseKey::from_phrase(&phrase).unwrap().did_key(),
        k.did_key()
    );
    let (k2, phrase2) = PhraseKey::generate();
    assert_ne!(*phrase, *phrase2);
    assert_ne!(k.did_key(), k2.did_key());
}

#[test]
fn confirm_words_checks_positions() {
    let phrase = abandon_art();
    assert!(confirm_words(
        &phrase,
        [0, 5, 23],
        ["abandon", "abandon", "art"]
    ));
    // Answers are normalised like the phrase.
    assert!(confirm_words(
        &phrase,
        [23, 1, 2],
        [" ART ", "Abandon", "abandon"]
    ));
    // The wrong word, the right word at the wrong place, out of range, repeats.
    assert!(!confirm_words(
        &phrase,
        [0, 5, 23],
        ["abandon", "abandon", "abandon"]
    ));
    assert!(!confirm_words(
        &phrase,
        [0, 5, 22],
        ["abandon", "abandon", "art"]
    ));
    assert!(!confirm_words(
        &phrase,
        [0, 5, 24],
        ["abandon", "abandon", "art"]
    ));
    assert!(!confirm_words(&phrase, [23, 23, 23], ["art", "art", "art"]));
    assert!(!confirm_words(
        &phrase,
        [0, 1, 1],
        ["abandon", "abandon", "abandon"]
    ));
    assert!(!confirm_words(
        &phrase,
        [2, 1, 2],
        ["abandon", "abandon", "abandon"]
    ));
    assert!(!confirm_words(
        &phrase,
        [0, 1, 2],
        ["", "abandon", "abandon"]
    ));
}

#[test]
fn debug_redacts() {
    let k = PhraseKey::from_phrase(&abandon_art()).unwrap();
    let d = format!("{k:?}");
    assert!(d.contains(ABANDON_ART_DID_KEY), "{d}");
    assert!(!d.contains("abandon"), "{d}");
    assert!(!d.contains("a94f532d"), "{d}");
    assert!(!d.to_lowercase().contains("a9 4f"), "{d}");
}

#[test]
fn soft_recovery_signs() {
    let key = SigningKey::from_bytes(KeyAlg::P256, &[5u8; 32]).unwrap();
    let r = SoftRecovery::new(key.clone());
    assert_eq!(r.did_key(), key.public().to_did_key());
    let sig = sign_checked(&*r.signer(), b"m").unwrap();
    key.public().verify(b"m", &sig).unwrap();
}

#[test]
fn scripted_tty_records_and_answers() {
    let tty = ScriptedTty::new(["first", "second"]);
    tty.show("hello").unwrap();
    assert_eq!(tty.read_line("? ").unwrap(), "first");
    assert_eq!(*tty.read_secret("pin: ").unwrap(), "second");
    assert!(tty.read_line("? ").is_err(), "the script ran out");
    assert_eq!(tty.shown(), vec!["hello", "? ", "pin: ", "? "]);
}

/// Derivation retries until a key is valid, so a broken HMAC or scalar check loops for
/// ever (the mutants at 2e47195 timed out); this fails instead of hanging the suite.
#[test]
fn slip10_derive_terminates() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (k, _) = slip10::derive(&hex("000102030405060708090a0b0c0d0e0f"), &[H, 1]);
        let _ = tx.send(k.to_vec());
    });
    let k = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("derive returned within 10 s");
    assert_eq!(
        k,
        hex("284e9d38d07d21e4e281b645089a94f4cf5a5a81369acf151a1c3a57f18b2129")
    );
}
