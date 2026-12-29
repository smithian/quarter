//! The runtime image the device keeps and pushes to the user's own registry: one
//! deterministic gzip layer (the static runtime binary and a CA bundle), a Docker v2
//! schema 2 config and manifest, and `image.json` naming every digest.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{check_base, sha256_digest};

pub const MANIFEST_TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const CONFIG_TYPE: &str = "application/vnd.docker.container.image.v1+json";
pub const LAYER_TYPE: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";

/// The oldest runtime this device can drive (N5): 0.2.0 takes the control write's
/// upsert, which the device sends puts as (A2-R7); 0.3.0 checks device tokens named
/// `"METHOD /path"` and takes the device list through `POST /control/v1/devices`
/// before hydrate (MED-2, MED-4); 0.4.0 reports its maximum lease, which the device
/// issues no longer than (decision 7, 2026-12-28), takes device tokens on the
/// firehose (decision 1) and a minimum device-list version (decision 5). An older
/// one would refuse the device.
pub const MIN_RUNTIME_VERSION: &str = "0.4.0";

const LAYER: &str = "layer.tar.gz";
const CONFIG: &str = "config.json";
const MANIFEST: &str = "manifest.json";
const META: &str = "image.json";
pub const BINARY_PATH: &str = "pdsswarm-runtime";
pub const CA_PATH: &str = "etc/ssl/certs/ca-certificates.crt";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMeta {
    pub manifest_digest: String,
    pub config_digest: String,
    pub layer_digest: String,
    /// The digest of the uncompressed layer tar.
    pub diff_id: String,
    /// The compressed layer's size in bytes.
    pub size: u64,
    pub runtime_version: String,
    pub ca_sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("the stored image is corrupt: {0}")]
    Corrupt(String),
    #[error(
        "runtime {have} is older than this device needs ({min}): run `pdsswarm image \
         build` and `pdsswarm image install`"
    )]
    TooOld { have: String, min: String },
    #[error("registry: {0}")]
    Registry(String),
    /// The binary's version could not be read, or contradicts the one given (A6-R1).
    #[error("the runtime binary's version: {0}")]
    Version(String),
}

/// What the runtime binary's version marker starts with (`pdsswarm_runtime::
/// VERSION_MARKER`: the prefix, the version, `;`).
pub const VERSION_MARKER_PREFIX: &str = "pdsswarm-runtime-version=";

/// What the version markers in a binary name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryVersion {
    /// No well-formed marker (a binary built before markers, or not the runtime).
    Absent,
    /// Every well-formed marker names this version.
    One(String),
    /// Two well-formed markers name different versions: never packed (A6-R2-1).
    Conflict(String, String),
}

/// The version the well-formed markers in `bin` name: a marker is the prefix, a SemVer
/// version and `;`. The version is never guessed (A6-R1): none is [`BinaryVersion::
/// Absent`], two that disagree [`BinaryVersion::Conflict`].
pub fn binary_version(bin: &[u8]) -> BinaryVersion {
    let prefix = VERSION_MARKER_PREFIX.as_bytes();
    let mut found: Option<&str> = None;
    let mut at = 0;
    while let Some(i) = bin[at..].windows(prefix.len()).position(|w| w == prefix) {
        let start = at + i + prefix.len();
        at = start;
        let rest = &bin[start..bin.len().min(start + 64)];
        let Some(end) = rest.iter().position(|&b| b == b';') else {
            continue;
        };
        let Ok(v) = std::str::from_utf8(&rest[..end]) else {
            continue;
        };
        if semver::Version::parse(v).is_err() {
            continue;
        }
        match found {
            Some(f) if f != v => return BinaryVersion::Conflict(f.into(), v.into()),
            _ => found = Some(v),
        }
    }
    found.map_or(BinaryVersion::Absent, |v| BinaryVersion::One(v.into()))
}

/// Whether `have` is at least `min` by SemVer 2.0.0 precedence (the `semver` crate's
/// parser and `cmp_precedence`): build metadata ignored, a pre-release below its
/// release. An unparseable version is old (A6-R3, A6-R2-3).
pub fn version_at_least(have: &str, min: &str) -> bool {
    match (semver::Version::parse(have), semver::Version::parse(min)) {
        (Ok(h), Ok(m)) => h.cmp_precedence(&m).is_ge(),
        _ => false,
    }
}

fn header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_ustar();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    h.set_size(size);
    h
}

/// The layer's tar: entries sorted by path, mtime 0, owned by root.
fn layer_tar(binary: &[u8], ca: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut b = tar::Builder::new(Vec::new());
    for dir in ["etc/", "etc/ssl/", "etc/ssl/certs/"] {
        let mut h = header(tar::EntryType::Directory, 0o755, 0);
        b.append_data(&mut h, dir, std::io::empty())?;
    }
    let mut h = header(tar::EntryType::Regular, 0o644, ca.len() as u64);
    b.append_data(&mut h, CA_PATH, ca)?;
    let mut h = header(tar::EntryType::Regular, 0o755, binary.len() as u64);
    b.append_data(&mut h, BINARY_PATH, binary)?;
    b.into_inner()
}

fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut e = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), flate2::Compression::new(6));
    e.write_all(data)?;
    e.finish()
}

fn gunzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// Pack `binary` and `ca_bundle` into an image in `out` (created if missing). The
/// version recorded is the one the binary's marker names ([`binary_version`]); `version`
/// is needed only for a binary with none, and must match a marker that is there. With
/// neither, nothing is packed: the version is never guessed (A6-R1).
pub fn pack(
    binary: &Path,
    ca_bundle: &Path,
    version: Option<&str>,
    out: &Path,
) -> Result<ImageMeta, ImageError> {
    let bin = std::fs::read(binary)?;
    let version = match (binary_version(&bin), version) {
        (BinaryVersion::Conflict(a, b), _) => {
            return Err(ImageError::Version(format!(
                "its markers disagree ({a} and {b}) in {}: not packed, whatever --version \
                 says",
                binary.display()
            )))
        }
        (BinaryVersion::One(have), Some(given)) if have != given => {
            return Err(ImageError::Version(format!(
                "the binary says {have}, --version says {given}"
            )))
        }
        (BinaryVersion::One(have), _) => have,
        (BinaryVersion::Absent, Some(given)) => given.to_string(),
        (BinaryVersion::Absent, None) => {
            return Err(ImageError::Version(format!(
                "no `{VERSION_MARKER_PREFIX}…;` marker in {}: pass --version only if you \
                 know what it is",
                binary.display()
            )))
        }
    };
    let version = version.as_str();
    let ca = std::fs::read(ca_bundle)?;
    let tar = layer_tar(&bin, &ca)?;
    let layer = gzip(&tar)?;
    let diff_id = sha256_digest(&tar);
    let layer_digest = sha256_digest(&layer);
    let config = serde_json::to_vec(&serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Entrypoint": [format!("/{BINARY_PATH}")],
            "Env": [format!("SSL_CERT_FILE=/{CA_PATH}")],
            "ExposedPorts": {"2583/tcp": {}},
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }))
    .expect("json");
    let config_digest = sha256_digest(&config);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": {"mediaType": CONFIG_TYPE, "size": config.len(), "digest": config_digest},
        "layers": [{"mediaType": LAYER_TYPE, "size": layer.len(), "digest": layer_digest}],
    }))
    .expect("json");
    let meta = ImageMeta {
        manifest_digest: sha256_digest(&manifest),
        config_digest,
        layer_digest,
        diff_id,
        size: layer.len() as u64,
        runtime_version: version.to_string(),
        ca_sha256: sha256_digest(&ca),
    };
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join(LAYER), &layer)?;
    std::fs::write(out.join(CONFIG), &config)?;
    std::fs::write(out.join(MANIFEST), &manifest)?;
    std::fs::write(
        out.join(META),
        serde_json::to_vec_pretty(&meta).expect("json"),
    )?;
    Ok(meta)
}

/// An image on disk whose every file matched `image.json` when it was opened.
#[derive(Clone, Debug)]
pub struct StoredImage {
    pub dir: PathBuf,
    pub meta: ImageMeta,
}

impl StoredImage {
    /// Open `dir`, re-hashing every file against `image.json`, and refuse a runtime
    /// older than [`MIN_RUNTIME_VERSION`].
    pub fn open(dir: &Path) -> Result<StoredImage, ImageError> {
        let meta: ImageMeta = serde_json::from_slice(&std::fs::read(dir.join(META))?)
            .map_err(|e| ImageError::Corrupt(format!("{META}: {e}")))?;
        let check = |name: &str, want: &str| -> Result<Vec<u8>, ImageError> {
            let bytes = std::fs::read(dir.join(name))?;
            if sha256_digest(&bytes) != want {
                return Err(ImageError::Corrupt(format!("{name} does not match {want}")));
            }
            Ok(bytes)
        };
        let layer = check(LAYER, &meta.layer_digest)?;
        check(CONFIG, &meta.config_digest)?;
        check(MANIFEST, &meta.manifest_digest)?;
        if layer.len() as u64 != meta.size {
            return Err(ImageError::Corrupt(format!("{LAYER} size")));
        }
        if sha256_digest(&gunzip(&layer)?) != meta.diff_id {
            return Err(ImageError::Corrupt(format!("{LAYER} diff_id")));
        }
        if !version_at_least(&meta.runtime_version, MIN_RUNTIME_VERSION) {
            return Err(ImageError::TooOld {
                have: meta.runtime_version,
                min: MIN_RUNTIME_VERSION.into(),
            });
        }
        Ok(StoredImage {
            dir: dir.to_path_buf(),
            meta,
        })
    }

    /// Verify the image in `from`, then copy it to `{state_dir}/runtime-image/`.
    pub fn install(from: &Path, state_dir: &Path) -> Result<StoredImage, ImageError> {
        StoredImage::open(from)?;
        let dest = Self::installed_dir(state_dir);
        let tmp = state_dir.join("runtime-image.tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        for f in [LAYER, CONFIG, MANIFEST, META] {
            std::fs::copy(from.join(f), tmp.join(f))?;
        }
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::rename(&tmp, &dest)?;
        StoredImage::open(&dest)
    }

    /// Where `install` puts the image.
    pub fn installed_dir(state_dir: &Path) -> PathBuf {
        state_dir.join("runtime-image")
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, ImageError> {
        Ok(std::fs::read(self.dir.join(name))?)
    }
}

/// Whether a blob upload may go to `to`, the Location the registry at `base` answered
/// with: `Ok(true)` on the registry's own origin (its credentials go along), `Ok(false)`
/// elsewhere (they do not). Another origin must be https off loopback when the registry
/// is remote, so a registry cannot turn the upload into plain http or aim it at a
/// service on this machine (A3-R4); a loopback registry (the mocks) may also hand it to
/// plain http on loopback.
pub fn upload_target(base: &url::Url, to: &url::Url) -> Result<bool, String> {
    if to.origin() == base.origin() {
        return Ok(true);
    }
    if crate::daemon::is_loopback(base) {
        check_base(to.as_str())?;
        return Ok(false);
    }
    if to.scheme() != "https" || local_host(to) {
        return Err(format!(
            "the registry handed the upload to {}: only https to another host is followed",
            to.origin().ascii_serialization()
        ));
    }
    Ok(false)
}

/// Whether `u` names this machine or its link: `localhost` and `*.localhost` in any
/// spelling (letter case, a trailing dot), and loopback, unspecified and link-local
/// addresses, v4-mapped v6 included (A3-R11).
fn local_host(u: &url::Url) -> bool {
    use std::net::Ipv4Addr;
    let v4_local = |a: Ipv4Addr| a.is_loopback() || a.is_unspecified() || a.is_link_local();
    match u.host() {
        None => true,
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(a)) => v4_local(a),
        Some(url::Host::Ipv6(a)) => {
            a.is_loopback()
                || a.is_unspecified()
                // fe80::/10
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some_and(v4_local)
        }
    }
}

/// A Docker registry reached with Basic auth (the user's own Fly registry).
pub struct Registry {
    base: url::Url,
    user: String,
    password: Zeroizing<String>,
    http: reqwest::Client,
}

fn reg_err(e: impl std::fmt::Display) -> ImageError {
    ImageError::Registry(e.to_string())
}

impl Registry {
    pub fn new(base: &str, user: &str, password: Zeroizing<String>) -> Result<Self, ImageError> {
        Ok(Registry {
            base: check_base(base).map_err(ImageError::Registry)?,
            user: user.into(),
            password,
            // No redirects (a redirect would carry the credentials along), and connect
            // and read timeouts: a registry that stops answering ends the push.
            http: crate::http::client(crate::http::Config::SERVICE).map_err(reg_err)?,
        })
    }

    /// Fly's registry: user `x`, the API token without its `FlyV1 ` prefix.
    pub fn fly(base: &str, token: &str) -> Result<Self, ImageError> {
        let t = token.strip_prefix("FlyV1 ").unwrap_or(token);
        Registry::new(base, "x", Zeroizing::new(t.to_string()))
    }

    fn url(&self, path: &str) -> Result<url::Url, ImageError> {
        self.base.join(path).map_err(reg_err)
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.basic_auth(&self.user, Some(self.password.as_str()))
    }

    async fn has_blob(&self, repo: &str, digest: &str) -> Result<bool, ImageError> {
        let r = self
            .auth(
                self.http
                    .head(self.url(&format!("/v2/{repo}/blobs/{digest}"))?),
            )
            .send()
            .await
            .map_err(reg_err)?;
        match r.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            s => Err(reg_err(format!("HEAD blob {digest}: {s}"))),
        }
    }

    async fn upload(&self, repo: &str, digest: &str, bytes: Vec<u8>) -> Result<(), ImageError> {
        let r = self
            .auth(
                self.http
                    .post(self.url(&format!("/v2/{repo}/blobs/uploads/"))?),
            )
            .header(reqwest::header::CONTENT_LENGTH, "0")
            .send()
            .await
            .map_err(reg_err)?;
        if r.status().as_u16() != 202 {
            return Err(reg_err(format!("start upload: {}", r.status())));
        }
        let loc = r
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| reg_err("upload without a Location"))?;
        let mut to = self.base.join(loc).map_err(reg_err)?;
        to.query_pairs_mut().append_pair("digest", digest);
        // The registry's credentials go only to its own origin (HIGH-13.4).
        let put = match upload_target(&self.base, &to).map_err(ImageError::Registry)? {
            true => self.auth(self.http.put(to)),
            false => self.http.put(to),
        };
        let r = put
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .map_err(reg_err)?;
        if r.status().as_u16() != 201 {
            return Err(reg_err(format!("upload {digest}: {}", r.status())));
        }
        Ok(())
    }

    /// Push `image` as `{repo}:{tag}`: each blob the registry lacks, then the manifest.
    /// Returns the manifest digest, which the registry must confirm.
    pub async fn push(
        &self,
        repo: &str,
        tag: &str,
        image: &StoredImage,
    ) -> Result<String, ImageError> {
        let m = &image.meta;
        for (name, digest) in [(LAYER, &m.layer_digest), (CONFIG, &m.config_digest)] {
            if !self.has_blob(repo, digest).await? {
                let bytes = image.read(name)?;
                if sha256_digest(&bytes) != *digest {
                    return Err(ImageError::Corrupt(name.into()));
                }
                self.upload(repo, digest, bytes).await?;
            }
        }
        let manifest = image.read(MANIFEST)?;
        if sha256_digest(&manifest) != m.manifest_digest {
            return Err(ImageError::Corrupt(MANIFEST.into()));
        }
        let r = self
            .auth(
                self.http
                    .put(self.url(&format!("/v2/{repo}/manifests/{tag}"))?),
            )
            .header(reqwest::header::CONTENT_TYPE, MANIFEST_TYPE)
            .body(manifest)
            .send()
            .await
            .map_err(reg_err)?;
        if r.status().as_u16() != 201 {
            return Err(reg_err(format!("manifest: {}", r.status())));
        }
        let got = r
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != m.manifest_digest {
            return Err(reg_err(format!(
                "registry stored {got:?}, pushed {}",
                m.manifest_digest
            )));
        }
        Ok(m.manifest_digest.clone())
    }
}
