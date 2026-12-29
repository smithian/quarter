//! The runtime image: packing, the stored copy, and the registry push (plan 4b, Task 1).

mod support;

use std::io::Read;
use std::path::{Path, PathBuf};

use pdsswarm_device::provision::image::{
    pack, ImageError, Registry, StoredImage, MANIFEST_TYPE, MIN_RUNTIME_VERSION,
};
use pdsswarm_device::provision::sha256_digest;
use support::cloud::MockRegistry;
use zeroize::Zeroizing;

fn inputs(dir: &Path) -> (PathBuf, PathBuf) {
    let bin = dir.join("bin");
    let ca = dir.join("ca.pem");
    std::fs::write(&bin, b"\x7fELF not really a binary").unwrap();
    std::fs::write(&ca, b"-----BEGIN CERTIFICATE-----\nabc\n").unwrap();
    (bin, ca)
}

fn packed(dir: &Path) -> StoredImage {
    let (bin, ca) = inputs(dir);
    pack(&bin, &ca, Some(MIN_RUNTIME_VERSION), &dir.join("img")).unwrap();
    StoredImage::open(&dir.join("img")).unwrap()
}

fn layer_tar(img: &StoredImage) -> Vec<u8> {
    let gz = std::fs::read(img.dir.join("layer.tar.gz")).unwrap();
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_end(&mut tar)
        .unwrap();
    tar
}

#[test]
fn pack_is_deterministic() {
    let d = tempfile::tempdir().unwrap();
    let (bin, ca) = inputs(d.path());
    let a = pack(&bin, &ca, Some(MIN_RUNTIME_VERSION), &d.path().join("a")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let b = pack(&bin, &ca, Some(MIN_RUNTIME_VERSION), &d.path().join("b")).unwrap();
    assert_eq!(a, b);
    for f in ["layer.tar.gz", "config.json", "manifest.json"] {
        assert_eq!(
            std::fs::read(d.path().join("a").join(f)).unwrap(),
            std::fs::read(d.path().join("b").join(f)).unwrap(),
            "{f}"
        );
    }
}

#[test]
fn layer_has_binary_and_ca_with_modes() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let tar = layer_tar(&img);
    let mut a = tar::Archive::new(&tar[..]);
    let mut seen = Vec::new();
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let h = e.header().clone();
        let path = e.path().unwrap().to_string_lossy().to_string();
        assert_eq!(h.mtime().unwrap(), 0, "{path}");
        assert_eq!(h.uid().unwrap(), 0, "{path}");
        assert_eq!(h.gid().unwrap(), 0, "{path}");
        let mut body = Vec::new();
        e.read_to_end(&mut body).unwrap();
        seen.push((path, h.mode().unwrap(), body));
    }
    let paths: Vec<&str> = seen.iter().map(|(p, _, _)| p.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "entries are sorted");
    let get = |p: &str| seen.iter().find(|(q, _, _)| q == p).unwrap();
    let bin = get("pdsswarm-runtime");
    assert_eq!(bin.1, 0o755);
    assert_eq!(bin.2, b"\x7fELF not really a binary");
    let ca = get("etc/ssl/certs/ca-certificates.crt");
    assert_eq!(ca.1, 0o644);
    assert_eq!(
        img.meta.ca_sha256,
        sha256_digest(b"-----BEGIN CERTIFICATE-----\nabc\n")
    );
    // The config runs the binary with the bundle.
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(img.dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(config["architecture"], "amd64");
    assert_eq!(config["os"], "linux");
    assert_eq!(
        config["config"]["Entrypoint"],
        serde_json::json!(["/pdsswarm-runtime"])
    );
    assert_eq!(
        config["config"]["Env"],
        serde_json::json!(["SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"])
    );
    assert!(config["config"]["ExposedPorts"]["2583/tcp"].is_object());
}

#[test]
fn diff_id_is_uncompressed_digest() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let tar = layer_tar(&img);
    assert_eq!(img.meta.diff_id, sha256_digest(&tar));
    let gz = std::fs::read(img.dir.join("layer.tar.gz")).unwrap();
    assert_eq!(img.meta.layer_digest, sha256_digest(&gz));
    assert_ne!(img.meta.diff_id, img.meta.layer_digest);
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(img.dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        config["rootfs"],
        serde_json::json!({"type": "layers", "diff_ids": [img.meta.diff_id]})
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(img.dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    assert_eq!(manifest["mediaType"], MANIFEST_TYPE);
    assert_eq!(manifest["config"]["digest"], img.meta.config_digest);
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
    );
    assert_eq!(manifest["layers"][0]["size"], gz.len() as u64);
}

#[test]
fn corrupt_store_refused() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let state = d.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let installed = StoredImage::install(&img.dir, &state).unwrap();
    assert_eq!(installed.meta, img.meta);
    assert_eq!(installed.dir, StoredImage::installed_dir(&state));
    for f in ["layer.tar.gz", "config.json", "manifest.json"] {
        let p = installed.dir.join(f);
        let good = std::fs::read(&p).unwrap();
        let mut bad = good.clone();
        bad.push(b' ');
        std::fs::write(&p, &bad).unwrap();
        assert!(
            matches!(
                StoredImage::open(&installed.dir),
                Err(ImageError::Corrupt(_))
            ),
            "{f}"
        );
        std::fs::write(&p, &good).unwrap();
    }
    StoredImage::open(&installed.dir).unwrap();
    // A corrupt source is not installed.
    std::fs::write(img.dir.join("config.json"), b"{}").unwrap();
    assert!(matches!(
        StoredImage::install(&img.dir, &state),
        Err(ImageError::Corrupt(_))
    ));
}

/// The runtime in this workspace is one the device drives: the floor moves with it.
#[test]
fn runtime_version_meets_the_floor() {
    assert_eq!(MIN_RUNTIME_VERSION, pdsswarm_runtime::VERSION);
}

#[test]
fn old_runtime_version_refused() {
    let d = tempfile::tempdir().unwrap();
    let (bin, ca) = inputs(d.path());
    // 0.1.0 predates the control write's upsert (A2-R7): a device that sends puts as
    // upserts deploys no runtime that would refuse them.
    // 0.3.0 reports no maximum lease (decision 7, 2026-12-28).
    for old in ["0.0.9", "0.1.0", "0.3.0"] {
        pack(&bin, &ca, Some(old), &d.path().join(old)).unwrap();
        assert!(
            matches!(
                StoredImage::open(&d.path().join(old)),
                Err(ImageError::TooOld { .. })
            ),
            "{old}"
        );
    }
    pack(&bin, &ca, Some("0.10.0"), &d.path().join("new")).unwrap();
    StoredImage::open(&d.path().join("new")).unwrap();
    pack(&bin, &ca, Some("garbage"), &d.path().join("bad")).unwrap();
    assert!(StoredImage::open(&d.path().join("bad")).is_err());
}

/// Choice A (B2): a saved image too old to deploy names the remedy, so the provider
/// commands that report it say what to run.
#[test]
fn an_old_installed_image_names_the_rebuild() {
    let d = tempfile::tempdir().unwrap();
    let (bin, ca) = inputs(d.path());
    pack(&bin, &ca, Some("0.3.0"), &d.path().join("old")).unwrap();
    let e = StoredImage::open(&d.path().join("old")).unwrap_err();
    assert!(matches!(e, ImageError::TooOld { .. }), "{e}");
    let m = e.to_string();
    assert!(m.contains("pdsswarm image build"), "{m}");
    assert!(m.contains("pdsswarm image install"), "{m}");
}

fn uploads(reg: &MockRegistry) -> usize {
    reg.calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path.ends_with("/blobs/uploads/"))
        .count()
}

#[tokio::test]
async fn push_uploads_missing_blobs_only() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let reg = MockRegistry::start().await;
    let r = Registry::new(&reg.url, "x", Zeroizing::new("tok".into())).unwrap();
    let digest = r.push("pds-abc", "v1", &img).await.unwrap();
    assert_eq!(digest, img.meta.manifest_digest);
    assert_eq!(reg.digest_of("pds-abc", "v1"), Some(digest.clone()));
    assert_eq!(uploads(&reg), 2);
    // Again: the blobs are there, so only the manifest goes up.
    r.push("pds-abc", "v2", &img).await.unwrap();
    assert_eq!(uploads(&reg), 2);
    let put = reg
        .calls()
        .into_iter()
        .rfind(|c| c.method == "PUT" && c.path.contains("/manifests/"))
        .unwrap();
    assert_eq!(put.header("content-type").unwrap(), MANIFEST_TYPE);
    // A missing blob goes up again.
    reg.state
        .lock()
        .unwrap()
        .blobs
        .remove(&img.meta.layer_digest);
    r.push("pds-abc", "v3", &img).await.unwrap();
    assert_eq!(uploads(&reg), 3);
}

#[tokio::test]
async fn push_follows_location_with_query() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let reg = MockRegistry::start().await;
    reg.state.lock().unwrap().location_query = true;
    let r = Registry::new(&reg.url, "x", Zeroizing::new("tok".into())).unwrap();
    r.push("pds-abc", "v1", &img).await.unwrap();
    let blob_puts: Vec<_> = reg
        .calls()
        .into_iter()
        .filter(|c| c.method == "PUT" && c.path.contains("/blobs/uploads/"))
        .collect();
    assert_eq!(blob_puts.len(), 2);
    for c in blob_puts {
        assert!(c.query.contains("_state=abc"), "{}", c.query);
        assert!(c.query.contains("digest=sha256%3A"), "{}", c.query);
    }
}

/// An upload `Location` on another host (HIGH-13.4) is followed without the
/// registry's credentials: the Fly token goes only to the registry's own origin. A
/// `Location` on a host no adapter may call (plain http off loopback) is refused.
#[tokio::test]
async fn push_sends_no_credentials_to_another_host() {
    use base64::Engine;
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let reg = MockRegistry::start().await;
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("x:fm2_secret")
    );
    reg.state.lock().unwrap().auth = Some(want.clone());
    let foreign = reg.foreign().await;
    let r = Registry::fly(&reg.url, "FlyV1 fm2_secret").unwrap();
    let digest = r.push("pds-abc", "v1", &img).await.unwrap();
    assert_eq!(reg.digest_of("pds-abc", "v1"), Some(digest));
    let away = reg.state.lock().unwrap().foreign_calls.clone();
    assert_eq!(away.len(), 2, "both blobs went to {}", foreign.url);
    for c in &away {
        assert_eq!(c.header("authorization"), None, "{} {}", c.method, c.path);
    }
    assert!(reg
        .calls()
        .iter()
        .all(|c| c.header("authorization").as_ref() == Some(&want)));

    let reg = MockRegistry::start().await;
    reg.state.lock().unwrap().upload_to = Some("http://storage.example".into());
    let r = Registry::fly(&reg.url, "fm2_secret").unwrap();
    assert!(matches!(
        r.push("pds-abc", "v1", &img).await,
        Err(ImageError::Registry(_))
    ));
}

/// A remote registry's upload Location must be https off loopback: it cannot turn the
/// upload into plain http, or aim it at a service on this machine (A3-R4). A loopback
/// registry (the mocks) may hand it to another loopback port.
#[test]
fn an_upload_location_cannot_downgrade_to_loopback() {
    use pdsswarm_device::provision::image::upload_target;
    let u = |s: &str| url::Url::parse(s).unwrap();
    let remote = u("https://registry.fly.io/");
    for to in [
        "http://127.0.0.1:18080/internal",
        "http://localhost:18080/internal",
        "http://[::1]:18080/internal",
        "https://127.0.0.1/internal",
        "https://localhost/internal",
        "http://storage.example/up",
        "https://localhost.:18080/internal",
        "https://sub.localhost:18080/internal",
        "https://LOCALHOST/internal",
        "https://[::ffff:127.0.0.1]:18080/internal",
        "https://0.0.0.0:18080/internal",
        "https://[::]:18080/internal",
        "https://169.254.169.254/latest",
        "https://[fe80::1]/internal",
        "https://[::ffff:169.254.169.254]/latest",
    ] {
        assert!(upload_target(&remote, &u(to)).is_err(), "{to}");
    }
    assert_eq!(
        upload_target(&remote, &u("https://storage.example/up")),
        Ok(false)
    );
    assert_eq!(
        upload_target(&remote, &u("https://registry.fly.io/v2/x/blobs/uploads/1")),
        Ok(true)
    );
    let mock = u("http://127.0.0.1:4000/");
    assert_eq!(
        upload_target(&mock, &u("http://127.0.0.1:4001/up")),
        Ok(false)
    );
    assert!(upload_target(&mock, &u("http://storage.example/up")).is_err());
}

#[tokio::test]
async fn push_rejects_digest_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let reg = MockRegistry::start().await;
    reg.state.lock().unwrap().wrong_digest = true;
    let r = Registry::new(&reg.url, "x", Zeroizing::new("tok".into())).unwrap();
    assert!(matches!(
        r.push("pds-abc", "v1", &img).await,
        Err(ImageError::Registry(_))
    ));
}

#[tokio::test]
async fn push_auth_strips_flyv1_prefix() {
    use base64::Engine;
    let d = tempfile::tempdir().unwrap();
    let img = packed(d.path());
    let reg = MockRegistry::start().await;
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("x:fm2_secret")
    );
    reg.state.lock().unwrap().auth = Some(want.clone());
    Registry::fly(&reg.url, "FlyV1 fm2_secret")
        .unwrap()
        .push("pds-abc", "v1", &img)
        .await
        .unwrap();
    assert!(reg
        .calls()
        .iter()
        .all(|c| c.header("authorization").as_ref() == Some(&want)));
    // A token without the prefix is used as it is.
    Registry::fly(&reg.url, "fm2_secret")
        .unwrap()
        .push("pds-abc", "v2", &img)
        .await
        .unwrap();
    // Plain http to anything but loopback is refused.
    assert!(Registry::fly("http://registry.example", "t").is_err());
}

/// The real cross-build (`scripts/build-runtime-image.sh`), when it exists.
#[test]
#[ignore = "needs target/x86_64-unknown-linux-musl/release/pdsswarm-runtime"]
fn packs_the_real_cross_build() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bin = root.join("target/x86_64-unknown-linux-musl/release/pdsswarm-runtime");
    let elf = std::fs::read(&bin).unwrap();
    assert_eq!(&elf[..4], b"\x7fELF");
    let d = tempfile::tempdir().unwrap();
    let meta = pack(&bin, Path::new("/etc/ssl/cert.pem"), None, d.path()).unwrap();
    assert_eq!(
        meta.runtime_version,
        pdsswarm_runtime::VERSION,
        "read from the binary"
    );
    let img = StoredImage::open(d.path()).unwrap();
    assert_eq!(img.meta, meta);
}

/// A6-R3: runtime versions compare as SemVer 2.0.0: build metadata is ignored, a
/// pre-release sorts below its release (and above every lower release), and anything
/// that is not `MAJOR.MINOR.PATCH[-PRE][+BUILD]` in plain digits is unparseable, so old.
#[test]
fn runtime_versions_compare_as_semver() {
    use pdsswarm_device::provision::image::version_at_least;
    let at_least = [
        ("0.3.0", "0.3.0"),
        ("0.3.0+build.1", "0.3.0"),
        ("0.3.1+git.abc", "0.3.0"),
        ("0.4.0-rc1", "0.3.0"),
        ("0.3.1-alpha.1", "0.3.0"),
        ("0.10.0", "0.9.0"),
        ("1.0.0", "0.3.0"),
        ("0.3.0-rc.2", "0.3.0-rc.1"),
        ("0.3.0-rc.10", "0.3.0-rc.9"),
        ("0.3.0-rc.a", "0.3.0-rc.1"),
        ("0.3.0-alpha.1", "0.3.0-alpha"),
        ("0.3.0", "0.3.0-rc.1"),
        // A6-R2-3: leading zeroes are allowed in build metadata and in an alphanumeric
        // pre-release identifier.
        ("0.3.0+001", "0.3.0"),
        ("0.3.0-01a", "0.3.0-1"),
        ("0.3.0-1a", "0.3.0-99999999999999999999"),
    ];
    for (have, min) in at_least {
        assert!(version_at_least(have, min), "{have} >= {min}");
    }
    let below_or_bad = [
        ("0.3.0-rc1", "0.3.0"),
        ("0.2.9", "0.3.0"),
        ("0.+3.0", "0.3.0"),
        ("+0.+3.+0", "0.3.0"),
        ("1", "0.3.0"),
        ("0.3", "0.3.0"),
        ("0.3.0.0", "0.3.0"),
        ("0.3.0-", "0.3.0"),
        ("0.3.0+", "0.3.0"),
        ("0.3.0-rc..1", "0.3.0"),
        (" 0.3.0", "0.3.0"),
        ("v0.3.0", "0.3.0"),
        ("0.3.0-rc.1", "0.3.0-rc.2"),
        ("", "0.3.0"),
        // A6-R2-3: no leading zeroes in a number; a numeric identifier, however long,
        // sorts below an alphanumeric one.
        ("0.03.0", "0.3.0"),
        ("01.0.0", "0.3.0"),
        ("0.3.00", "0.3.0"),
        ("0.3.0-01", "0.3.0-0"),
        ("0.3.0-99999999999999999999", "0.3.0-1a"),
    ];
    for (have, min) in below_or_bad {
        assert!(!version_at_least(have, min), "{have:?} not >= {min}");
    }
}

/// A6-R1: `pack` records the version the binary's marker names, takes `--version` only
/// for a binary without one (and only if it agrees with one that is there), and with
/// neither packs nothing rather than defaulting to the device's minimum.
#[test]
fn pack_reads_the_binary_version_and_never_guesses() {
    assert_eq!(
        pdsswarm_device::provision::image::VERSION_MARKER_PREFIX,
        pdsswarm_runtime::VERSION_MARKER_PREFIX
    );
    let d = tempfile::tempdir().unwrap();
    let (plain, ca) = inputs(d.path());
    let marked = d.path().join("marked");
    let mut bytes = b"\x7fELF ".to_vec();
    bytes.extend_from_slice(pdsswarm_runtime::VERSION_MARKER_PREFIX.as_bytes());
    // A stray prefix with no version after it is skipped.
    bytes.extend_from_slice(b"; junk ");
    bytes.extend_from_slice(pdsswarm_runtime::VERSION_MARKER_PREFIX.as_bytes());
    bytes.extend_from_slice(b"0.9.1; more");
    std::fs::write(&marked, &bytes).unwrap();

    let meta = pack(&marked, &ca, None, &d.path().join("a")).unwrap();
    assert_eq!(meta.runtime_version, "0.9.1");
    let meta = pack(&marked, &ca, Some("0.9.1"), &d.path().join("b")).unwrap();
    assert_eq!(meta.runtime_version, "0.9.1");
    let e = pack(&marked, &ca, Some("0.3.0"), &d.path().join("c")).unwrap_err();
    assert!(matches!(e, ImageError::Version(_)), "{e}");
    let e = pack(&plain, &ca, None, &d.path().join("d")).unwrap_err();
    assert!(matches!(e, ImageError::Version(_)), "{e}");
    assert!(!d.path().join("d").exists(), "nothing packed");
    // A marker whose version is not SemVer (a leading zero) is no marker (A6-R2-3).
    let zero = d.path().join("zero");
    let mut z = b"\x7fELF ".to_vec();
    z.extend_from_slice(pdsswarm_runtime::VERSION_MARKER_PREFIX.as_bytes());
    z.extend_from_slice(b"0.03.0;");
    std::fs::write(&zero, &z).unwrap();
    assert!(matches!(
        pack(&zero, &ca, None, &d.path().join("z")),
        Err(ImageError::Version(_))
    ));

    // Two markers that disagree name no version.
    let mut two = bytes.clone();
    two.extend_from_slice(pdsswarm_runtime::VERSION_MARKER_PREFIX.as_bytes());
    two.extend_from_slice(b"0.2.0;");
    let twice = d.path().join("twice");
    std::fs::write(&twice, &two).unwrap();
    // Refused whatever `--version` says (A6-R2-1), even one of the two.
    for (given, out) in [(Some("0.9.1"), "f"), (Some("9.9.9"), "g"), (None, "e")] {
        let e = pack(&twice, &ca, given, &d.path().join(out)).unwrap_err();
        assert!(matches!(e, ImageError::Version(_)), "{given:?}: {e}");
        assert!(e.to_string().contains("disagree"), "{given:?}: {e}");
        assert!(!d.path().join(out).exists(), "{given:?}: nothing packed");
    }
}

/// How `binary_version` reads markers: a version repeated (the linker may keep more
/// than one copy) is one version, not a conflict; and a marker's version ends within 64
/// bytes of its prefix, so a long run of text that happens to end in `;` is no marker.
#[test]
fn binary_version_reads_repeated_markers_and_bounds_the_version() {
    use pdsswarm_device::provision::image::{binary_version, BinaryVersion};
    let marker = |v: &str| {
        let mut m = pdsswarm_runtime::VERSION_MARKER_PREFIX.as_bytes().to_vec();
        m.extend_from_slice(v.as_bytes());
        m.push(b';');
        m
    };
    let mut twice = b"\x7fELF ".to_vec();
    twice.extend(marker("0.9.1"));
    twice.extend_from_slice(b" padding ");
    twice.extend(marker("0.9.1"));
    assert_eq!(binary_version(&twice), BinaryVersion::One("0.9.1".into()));

    // A valid SemVer version of 64 bytes or more lies past the bound.
    let long = format!("0.9.1-{}", "a".repeat(70));
    assert!(semver::Version::parse(&long).is_ok());
    let mut far = b"\x7fELF ".to_vec();
    far.extend(marker(&long));
    assert_eq!(binary_version(&far), BinaryVersion::Absent);
    // Just inside it, the version is read.
    let near = format!("0.9.1-{}", "a".repeat(57));
    assert_eq!(near.len(), 63);
    let mut close = b"\x7fELF ".to_vec();
    close.extend(marker(&near));
    assert_eq!(binary_version(&close), BinaryVersion::One(near));
}
