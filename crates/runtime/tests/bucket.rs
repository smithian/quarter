use std::collections::HashMap;

use pdsswarm_core::dagcbor::{cid_for_cbor, from_dag_cbor, to_dag_cbor};
use pdsswarm_core::sync::{Action, CommitEvent, RepoOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_runtime::bucket::{rfc3339, Bucket, BucketError, Head, LogEntry, LogEntryKind};
use pdsswarm_runtime::config::{Config, ConfigError};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn entry(n: u64, seq: u64) -> LogEntry {
    LogEntry {
        n,
        seq,
        time: rfc3339(T),
        snapshot: None,
        kind: LogEntryKind::Identity {
            did: DID.into(),
            handle: Some("alice.test".into()),
        },
    }
}

#[tokio::test]
async fn head_is_a_plain_cache() {
    let b = Bucket::memory();
    assert_eq!(b.read_head().await.unwrap(), None);
    let mut head = Head {
        n: 1,
        commit: cid_for_cbor(b"c1"),
        rev: Tid::from_parts(T, 1),
        seq: 10,
        snapshot: "snap/00000000000000000001.car".into(),
    };
    b.write_head(&head).await.unwrap();
    assert_eq!(b.read_head().await.unwrap(), Some(head.clone()));
    head.n = 2;
    head.seq = 11;
    b.write_head(&head).await.unwrap();
    assert_eq!(b.read_head().await.unwrap(), Some(head));
}

#[tokio::test]
async fn log_append_is_create_only_and_ordered() {
    let b = Bucket::memory();
    b.append_log(&entry(1, 5)).await.unwrap();
    b.append_log(&entry(3, 9)).await.unwrap();
    // n = 2 is missing: readers stop at the gap, so nothing past it is visible.
    let seqs = |v: Vec<LogEntry>| v.iter().map(|e| e.seq).collect::<Vec<_>>();
    assert_eq!(seqs(b.read_log_from(0).await.unwrap()), [5]);
    assert_eq!(b.log_bounds().await.unwrap(), Some((1, 1)));
    b.append_log(&entry(2, 7)).await.unwrap();
    assert_eq!(seqs(b.read_log_from(0).await.unwrap()), [5, 7, 9]);
    assert!(matches!(
        b.append_log(&entry(2, 8)).await,
        Err(BucketError::Exists)
    ));
    assert_eq!(b.get_log(2).await.unwrap().unwrap().seq, 7);
    assert_eq!(seqs(b.read_log_from(7).await.unwrap()), [9]);
    assert_eq!(seqs(b.read_log_from(9).await.unwrap()), Vec::<u64>::new());
    assert_eq!(b.log_bounds().await.unwrap(), Some((1, 3)));
    assert_eq!(b.oldest_seq().await.unwrap(), Some(5));
    // The tail walk from a stale hint finds the real tail.
    assert_eq!(b.log_tail_from(1).await.unwrap(), 3);
    assert_eq!(b.log_tail_from(3).await.unwrap(), 3);
    // Zero-padded keys sort numerically past 9 → 10.
    for n in 4..=11 {
        b.append_log(&entry(n, 10 + n)).await.unwrap();
    }
    assert_eq!(b.log_bounds().await.unwrap(), Some((1, 11)));
    assert_eq!(seqs(b.read_log_from(19).await.unwrap()), [20, 21]);
}

#[tokio::test]
async fn log_batches_and_the_first_entry_after_a_seq() {
    let b = Bucket::memory();
    assert_eq!(b.log_first().await.unwrap(), None);
    // Seqs 10, 20, …, 100 at n = 1..=10, then a gap at 11 and an orphan at 12.
    for n in 1..=10 {
        b.append_log(&entry(n, 10 * n)).await.unwrap();
    }
    b.append_log(&entry(12, 120)).await.unwrap();
    assert_eq!(b.log_first().await.unwrap(), Some(1));
    let ns = |v: Vec<LogEntry>| v.iter().map(|e| e.n).collect::<Vec<_>>();
    assert_eq!(ns(b.read_log_batch(1, 4).await.unwrap()), [1, 2, 3, 4]);
    // A batch stops at the gap, so the orphan is never served.
    assert_eq!(ns(b.read_log_batch(9, 4).await.unwrap()), [9, 10]);
    assert_eq!(
        ns(b.read_log_batch(11, 4).await.unwrap()),
        Vec::<u64>::new()
    );
    // A1-R6: a start near u64::MAX reads nothing rather than overflowing.
    assert_eq!(
        ns(b.read_log_batch(u64::MAX - 1, 4).await.unwrap()),
        Vec::<u64>::new()
    );
    for (seq, want) in [
        (0, 1),
        (5, 1),
        (10, 2),
        (15, 2),
        (90, 10),
        (99, 10),
        (100, 11),
    ] {
        assert_eq!(b.first_log_after(1, 10, seq).await.unwrap(), want, "{seq}");
    }
    // A pruned log is found by listing.
    b.delete("log/00000000000000000001").await.unwrap();
    b.delete("log/00000000000000000002").await.unwrap();
    assert_eq!(b.log_first().await.unwrap(), Some(3));
    assert_eq!(b.first_log_after(3, 10, 0).await.unwrap(), 3);
}

#[test]
fn log_entries_roundtrip_dagcbor() {
    let cid = cid_for_cbor(b"commit");
    let ev = CommitEvent {
        commit: cid,
        rev: Tid::from_parts(T, 2),
        since: Some(Tid::from_parts(T - 1, 2)),
        prev_data: Some(cid_for_cbor(b"data")),
        blocks: vec![1, 2, 3],
        ops: vec![RepoOp {
            action: Action::Create,
            path: "app.bsky.feed.post/3k".into(),
            cid: Some(cid_for_cbor(b"rec")),
            prev: None,
        }],
    };
    let kinds = [
        LogEntryKind::Commit {
            did: DID.into(),
            event: Box::new(ev),
            blobs: vec![cid_for_cbor(b"blob")],
        },
        LogEntryKind::Sync {
            did: DID.into(),
            blocks: vec![9, 9],
            rev: Tid::from_parts(T, 3),
        },
        LogEntryKind::Identity {
            did: DID.into(),
            handle: None,
        },
        LogEntryKind::Account {
            did: DID.into(),
            active: false,
            status: Some("deactivated".into()),
        },
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        let e = LogEntry {
            n: i as u64,
            seq: T + i as u64,
            time: rfc3339(T),
            snapshot: Some("snap/x.car".into()),
            kind,
        };
        let back: LogEntry = from_dag_cbor(&to_dag_cbor(&e).unwrap()).unwrap();
        assert_eq!(back, e);
    }
}

#[test]
fn rfc3339_formats_utc_millis() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(T + 123_456), "2023-11-14T22:13:20.123Z");
    assert_eq!(rfc3339(951_782_400_000_000), "2000-02-29T00:00:00.000Z");
}

#[tokio::test]
async fn session_secret_is_stable() {
    let b = Bucket::memory();
    let s1 = b.session_secret().await.unwrap();
    let s2 = b.session_secret().await.unwrap();
    assert_eq!(s1, s2);
    assert_ne!(s1, [0u8; 32]);
    assert_ne!(Bucket::memory().session_secret().await.unwrap(), s1);
}

#[tokio::test]
async fn snapshot_and_account_state_roundtrip() {
    let b = Bucket::memory();
    let root = pdsswarm_core::dagcbor::cid_for_raw(b"root");
    let key = b.put_snapshot(7, &root, vec![1, 2, 3]).await.unwrap();
    assert_eq!(key, format!("snap/00000000000000000007-{root}.car"));
    assert_eq!(b.get_snapshot(&key).await.unwrap(), vec![1, 2, 3]);
    // Create-only: a second put under the same key keeps the first object.
    assert_eq!(b.put_snapshot(7, &root, vec![9]).await.unwrap(), key);
    assert_eq!(b.get_snapshot(&key).await.unwrap(), vec![1, 2, 3]);
    let mut st = b.get_account_state().await.unwrap();
    assert_eq!(st, Default::default());
    st.password_hash = Some("$argon2id$x".into());
    st.preferences = vec![serde_json::json!({"$type": "app.bsky.actor.defs#adultContentPref"})];
    b.put_account_state(&st).await.unwrap();
    assert_eq!(b.get_account_state().await.unwrap(), st);
}

/// Decision 5: the minimum device-list version is a plain number, 0 when unset.
#[test]
fn config_reads_the_minimum_device_list_version() {
    let with = |v: Option<&str>| {
        Config::from_vars(|k| match k {
            "PDSSWARM_DID" => Some(DID.to_string()),
            "PDSSWARM_HOSTNAME" => Some("pds.example".into()),
            "PDSSWARM_BUCKET_URL" => Some("memory://".into()),
            "PDSSWARM_MIN_DEVICE_LIST_VERSION" => v.map(str::to_string),
            _ => None,
        })
    };
    assert_eq!(with(None).unwrap().min_device_list_version, 0);
    assert_eq!(with(Some("7")).unwrap().min_device_list_version, 7);
    assert_eq!(
        with(Some("x")).err(),
        Some(ConfigError::Invalid("PDSSWARM_MIN_DEVICE_LIST_VERSION"))
    );
}

#[test]
fn config_from_env_requires_did_hostname_and_bucket() {
    let vars = |pairs: &[(&str, &str)]| {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| m.get(k).cloned()
    };
    assert_eq!(
        Config::from_vars(vars(&[("PDSSWARM_HOSTNAME", "pds.example")])).err(),
        Some(ConfigError::Missing("PDSSWARM_DID"))
    );
    assert_eq!(
        Config::from_vars(vars(&[("PDSSWARM_DID", DID)])).err(),
        Some(ConfigError::Missing("PDSSWARM_HOSTNAME"))
    );
    // H2: no default bucket; `memory://` only when given explicitly.
    assert_eq!(
        Config::from_vars(vars(&[
            ("PDSSWARM_DID", DID),
            ("PDSSWARM_HOSTNAME", "pds.example"),
        ]))
        .err(),
        Some(ConfigError::Missing("PDSSWARM_BUCKET_URL"))
    );
    let c = Config::from_vars(vars(&[
        ("PDSSWARM_DID", DID),
        ("PDSSWARM_HOSTNAME", "pds.example"),
        ("PDSSWARM_BUCKET_URL", "memory://"),
    ]))
    .unwrap();
    assert_eq!(c.bucket_url, "memory://");
    assert_eq!(c.did, DID);
    assert_eq!(c.hostname, "pds.example");
    assert_eq!(c.plc_url, "https://plc.directory");
    assert_eq!(c.appview, "did:web:api.bsky.app#bsky_appview");
    assert_eq!(c.lease_cfg, Default::default());
    assert_eq!(c.hydrate_body_micros, 60_000_000);
    assert_eq!(c.secrets_check_micros, 900_000_000);
    assert_eq!(c.client_ip_header, None);
    let c = Config::from_vars(vars(&[
        ("PDSSWARM_DID", DID),
        ("PDSSWARM_HOSTNAME", "pds.example"),
        ("PDSSWARM_BUCKET_URL", "memory://"),
        ("PDSSWARM_CLIENT_IP_HEADER", "Fly-Client-IP"),
        ("PDSSWARM_SECRETS_CHECK_SECS", "60"),
    ]))
    .unwrap();
    assert_eq!(c.client_ip_header.unwrap().as_str(), "fly-client-ip");
    assert_eq!(c.secrets_check_micros, 60_000_000);
    assert_eq!(
        Config::from_vars(vars(&[
            ("PDSSWARM_DID", DID),
            ("PDSSWARM_HOSTNAME", "pds.example"),
            ("PDSSWARM_BUCKET_URL", "memory://"),
            ("PDSSWARM_CLIENT_IP_HEADER", "not a header"),
        ]))
        .unwrap_err(),
        ConfigError::Invalid("PDSSWARM_CLIENT_IP_HEADER")
    );
    let c = Config::from_vars(vars(&[
        ("PDSSWARM_DID", DID),
        ("PDSSWARM_HOSTNAME", "pds.example"),
        ("PDSSWARM_LEASE_LENGTH_SECS", "900"),
        ("PDSSWARM_LEASE_SKEW_SECS", "10"),
        ("PDSSWARM_BUCKET_URL", "file:///tmp/x"),
        ("PDSSWARM_HYDRATE_BODY_SECS", "5"),
    ]))
    .unwrap();
    assert_eq!(c.hydrate_body_micros, 5_000_000);
    assert_eq!(c.lease_cfg.length_micros, 900_000_000);
    assert_eq!(c.lease_cfg.skew_margin_micros, 10_000_000);
    assert_eq!(c.bucket_url, "file:///tmp/x");
    assert_eq!(
        Config::from_vars(vars(&[
            ("PDSSWARM_DID", DID),
            ("PDSSWARM_HOSTNAME", "pds.example"),
            ("PDSSWARM_BUCKET_URL", "memory://"),
            ("PDSSWARM_LEASE_SKEW_SECS", "ten"),
        ]))
        .err(),
        Some(ConfigError::Invalid("PDSSWARM_LEASE_SKEW_SECS"))
    );
    // LOW-1: seconds that overflow in microseconds are invalid, not a panic.
    for k in [
        "PDSSWARM_LEASE_LENGTH_SECS",
        "PDSSWARM_LEASE_SKEW_SECS",
        "PDSSWARM_HYDRATE_BODY_SECS",
        "PDSSWARM_SECRETS_CHECK_SECS",
        "PDSSWARM_FIREHOSE_PING_SECS",
    ] {
        let max = u64::MAX.to_string();
        assert_eq!(
            Config::from_vars(vars(&[
                ("PDSSWARM_DID", DID),
                ("PDSSWARM_HOSTNAME", "pds.example"),
                ("PDSSWARM_BUCKET_URL", "memory://"),
                (k, max.as_str()),
            ]))
            .err(),
            Some(ConfigError::Invalid(k))
        );
    }
    // A1-R1: the firehose ping interval defaults to 30 s and is never zero.
    let ping = |v: Option<&str>| {
        let mut kv = vec![
            ("PDSSWARM_DID", DID),
            ("PDSSWARM_HOSTNAME", "pds.example"),
            ("PDSSWARM_BUCKET_URL", "memory://"),
        ];
        kv.extend(v.map(|v| ("PDSSWARM_FIREHOSE_PING_SECS", v)));
        Config::from_vars(vars(&kv)).map(|c| c.firehose_ping_micros)
    };
    assert_eq!(ping(None), Ok(30_000_000));
    assert_eq!(ping(Some("1")), Ok(1_000_000));
    assert_eq!(
        ping(Some("0")),
        Err(ConfigError::Invalid("PDSSWARM_FIREHOSE_PING_SECS"))
    );
}

#[test]
fn an_entry_zero_naming_a_snapshot_is_a_chain_error() {
    // LOW-1: `n` is read from the bucket; entry 0 naming a snapshot once underflowed
    // `n - 1`.
    use pdsswarm_runtime::repo_state::{BootError, RepoState};
    let mut st = RepoState::empty(DID);
    let mut e = entry(0, 1);
    e.snapshot = Some("snap/x.car".into());
    assert!(matches!(
        st.apply_entry(&e),
        Err(BootError::Chain { n: 0, .. })
    ));
}

#[tokio::test]
async fn open_parses_bucket_urls() {
    // memory://
    let b = Bucket::open("memory://", std::iter::empty()).unwrap();
    assert!(b.read_head().await.unwrap().is_none());
    // file:// with a prefix: objects land under it.
    let dir = std::env::temp_dir().join(format!("pdsswarm-open-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("file://{}/acct", dir.display());
    let b = Bucket::open(&url, std::iter::empty()).unwrap();
    let head = Head {
        n: 1,
        commit: pdsswarm_core::dagcbor::cid_for_raw(b"x"),
        rev: pdsswarm_core::tid::Tid::from_parts(1, 0),
        seq: 1,
        snapshot: "snap/1.car".into(),
    };
    b.write_head(&head).await.unwrap();
    assert!(dir.join("acct").join("head").exists());
    std::fs::remove_dir_all(&dir).unwrap();
    // Bad URLs and unknown schemes.
    assert!(Bucket::open("not a url", std::iter::empty()).is_err());
    assert!(Bucket::open("ftp://x/y", std::iter::empty()).is_err());
    // s3:// with options from the environment's AWS_* names.
    let opts = [
        ("AWS_REGION".to_string(), "auto".to_string()),
        ("HOME".to_string(), "/x".to_string()),
    ];
    assert!(Bucket::open("s3://bucket/acct", opts).is_ok());
}
