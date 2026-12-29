use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_cbor, cid_for_raw, to_dag_cbor};
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::frame::{decode_frame, Frame};
use pdsswarm_core::lease::{Lease, LeaseBody, Release, ReleaseBody, LEASE_TYPE, RELEASE_TYPE};
use pdsswarm_core::rebase::{OverwrittenRecord, ProvisionalCommit, Side};
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::sync::{Action, CommitEvent, RepoOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::wire::{from_json, to_json};
use pdsswarm_core::Ipld;
use serde_json::{json, Value};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn k(b: u8) -> String {
    SigningKey::from_bytes(KeyAlg::P256, &[b; 32])
        .unwrap()
        .public()
        .to_did_key()
}

fn lease() -> Lease {
    Lease {
        body: LeaseBody {
            ty: LEASE_TYPE.into(),
            did: DID.into(),
            holder: "rt-abc".into(),
            epoch: T,
            not_before: T,
            expires: T + 1000,
            last_rev: Some(Tid::from_parts(T, 3)),
            skew_micros: 30_000_000,
            issuer: k(6),
        },
        sig: vec![7u8; 64],
    }
}

fn release() -> Release {
    Release {
        body: ReleaseBody {
            ty: RELEASE_TYPE.into(),
            did: DID.into(),
            holder: "rt-abc".into(),
            epoch: T,
            last_rev: None,
        },
        sig: vec![8u8; 64],
    }
}

fn list() -> DeviceList {
    DeviceList {
        body: DeviceListBody {
            ty: DEVICE_LIST_TYPE.into(),
            did: DID.into(),
            version: T,
            devices: vec![Device {
                id: "mac".into(),
                control_key: k(5),
            }],
            lease_key: k(6),
            issuer: k(1),
        },
        sig: vec![9u8; 64],
    }
}

fn event() -> CommitEvent {
    CommitEvent {
        commit: cid_for_cbor(b"commit"),
        rev: Tid::from_parts(T, 1),
        since: None,
        prev_data: Some(cid_for_cbor(b"data")),
        blocks: vec![1, 2, 3],
        ops: vec![RepoOp {
            action: Action::Create,
            path: "app.bsky.feed.post/abc".into(),
            cid: Some(cid_for_raw(b"rec")),
            prev: None,
        }],
    }
}

/// Golden JSON, printed by `pdsswarm_runtime::wire::to_json` before the move (3cc3500).
const GOLDEN_LEASE: &str = r#"{"body":{"$type":"pdsswarm.lease.v1","did":"did:plc:abcdefghijklmnopqrstuvwx","epoch":1700000000000000,"expires":1700000000001000,"holder":"rt-abc","issuer":"did:key:zDnaecJEhdhuFDEpFmcuDKMGz7DkDT9b4tZALSwVodLwgvQ3a","lastRev":"3ke6kg3wk2225","notBefore":1700000000000000,"skewMicros":30000000},"sig":{"$bytes":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw"}}"#;
const GOLDEN_RELEASE: &str = r#"{"body":{"$type":"pdsswarm.lease-release.v1","did":"did:plc:abcdefghijklmnopqrstuvwx","epoch":1700000000000000,"holder":"rt-abc","lastRev":null},"sig":{"$bytes":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA"}}"#;
const GOLDEN_LIST: &str = r#"{"body":{"$type":"pdsswarm.device-list.v2","devices":[{"controlKey":"did:key:zDnaeiAaQi9WgMeD7FpbYmLET69YCKgbkVz5hWZKH3VmXLhPW","id":"mac"}],"did":"did:plc:abcdefghijklmnopqrstuvwx","issuer":"did:key:zDnaeXxvmFHMHjqgQTbadpWG7gPHwnga1i7SMwxrV2BSdUjAD","leaseKey":"did:key:zDnaecJEhdhuFDEpFmcuDKMGz7DkDT9b4tZALSwVodLwgvQ3a","version":1700000000000000},"sig":{"$bytes":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQ"}}"#;
const GOLDEN_EVENT: &str = r#"{"blocks":{"$bytes":"AQID"},"commit":{"$link":"bafyreievaxfmw7drb3ixcjp4y3ftm2pi3xfgzdgyv5vdd5vtzvsgatbqta"},"ops":[{"action":"create","cid":{"$link":"bafkreigligzyhb6w7sqbe4v6am4a6y2wr7gl24smfgnoldunksgzdnt2la"},"path":"app.bsky.feed.post/abc"}],"prevData":{"$link":"bafyreib2n2yhsdzzvsd4stzyk2zn2lc5cehgqelaejq2tkjd2o5shloiw4"},"rev":"3ke6kg3wk2223","since":null}"#;

fn golden(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn wire_roundtrip_matches_runtime_encoding() {
    assert_eq!(to_json(&lease()).unwrap(), golden(GOLDEN_LEASE));
    assert_eq!(to_json(&release()).unwrap(), golden(GOLDEN_RELEASE));
    assert_eq!(to_json(&list()).unwrap(), golden(GOLDEN_LIST));
    assert_eq!(to_json(&event()).unwrap(), golden(GOLDEN_EVENT));
    assert_eq!(from_json::<Lease>(&golden(GOLDEN_LEASE)).unwrap(), lease());
    assert_eq!(
        from_json::<Release>(&golden(GOLDEN_RELEASE)).unwrap(),
        release()
    );
    assert_eq!(
        from_json::<DeviceList>(&golden(GOLDEN_LIST)).unwrap(),
        list()
    );
    assert_eq!(
        from_json::<CommitEvent>(&golden(GOLDEN_EVENT)).unwrap(),
        event()
    );
    // The signed bytes survive: the DAG-CBOR of the decoded body is the original's.
    let back: Lease = from_json(&golden(GOLDEN_LEASE)).unwrap();
    assert_eq!(
        to_dag_cbor(&back.body).unwrap(),
        to_dag_cbor(&lease().body).unwrap()
    );
}

/// Header then body, as the runtime's firehose writes a frame.
fn frame(header: Value, body: &Ipld) -> Vec<u8> {
    let mut out = to_dag_cbor(&atjson_to_ipld(&header).unwrap()).unwrap();
    out.extend(to_dag_cbor(body).unwrap());
    out
}

fn ipld(v: Value) -> Ipld {
    atjson_to_ipld(&v).unwrap()
}

#[test]
fn frame_decode_commit_and_error() {
    let ev = event();
    let body = ipld(json!({
        "seq": 42,
        "rebase": false,
        "tooBig": false,
        "repo": DID,
        "commit": {"$link": ev.commit.to_string()},
        "rev": ev.rev.to_string(),
        "since": null,
        "blocks": {"$bytes": "AQID"},
        "ops": [{"action": "create", "cid": {"$link": ev.ops[0].cid.unwrap().to_string()}, "path": ev.ops[0].path}],
        "blobs": [],
        "prevData": {"$link": ev.prev_data.unwrap().to_string()},
        "time": "2026-12-21T00:00:00.000Z",
    }));
    let bytes = frame(json!({"op": 1, "t": "#commit"}), &body);
    let f = Frame::decode(&bytes).unwrap();
    assert_eq!(
        f,
        Frame::Commit {
            seq: 42,
            repo: DID.into(),
            event: Box::new(ev),
            time: "2026-12-21T00:00:00.000Z".into(),
        }
    );
    assert_eq!(f.seq(), Some(42));
    let (h, b) = decode_frame(&bytes).unwrap();
    assert_eq!(h, ipld(json!({"op": 1, "t": "#commit"})));
    assert_eq!(b, body);

    let err = frame(
        json!({"op": -1}),
        &ipld(json!({"error": "FutureCursor", "message": "cursor is in the future"})),
    );
    assert_eq!(
        Frame::decode(&err).unwrap(),
        Frame::Error {
            error: "FutureCursor".into(),
            message: Some("cursor is in the future".into()),
        }
    );
    let info = frame(
        json!({"op": 1, "t": "#info"}),
        &ipld(json!({"name": "OutdatedCursor", "message": "old"})),
    );
    assert_eq!(
        Frame::decode(&info).unwrap(),
        Frame::Info {
            name: "OutdatedCursor".into(),
            message: Some("old".into()),
        }
    );
    let acct = frame(
        json!({"op": 1, "t": "#account"}),
        &ipld(json!({"seq": 7, "did": DID, "time": "t", "active": false, "status": "takendown"})),
    );
    assert_eq!(
        Frame::decode(&acct).unwrap(),
        Frame::Account {
            seq: 7,
            did: DID.into(),
            active: false,
            status: Some("takendown".into()),
            time: "t".into(),
        }
    );
    let ident = frame(
        json!({"op": 1, "t": "#identity"}),
        &ipld(json!({"seq": 8, "did": DID, "time": "t"})),
    );
    assert_eq!(
        Frame::decode(&ident).unwrap(),
        Frame::Identity {
            seq: 8,
            did: DID.into(),
            handle: None,
            time: "t".into(),
        }
    );
    let sync = frame(
        json!({"op": 1, "t": "#sync"}),
        &ipld(
            json!({"seq": 9, "did": DID, "blocks": {"$bytes": "AQID"}, "rev": ev_rev(), "time": "t"}),
        ),
    );
    assert_eq!(
        Frame::decode(&sync).unwrap(),
        Frame::Sync {
            seq: 9,
            did: DID.into(),
            blocks: vec![1, 2, 3],
            rev: Tid::from_parts(T, 1),
            time: "t".into(),
        }
    );
    let unknown = frame(json!({"op": 1, "t": "#labels"}), &ipld(json!({"seq": 1})));
    assert_eq!(
        Frame::decode(&unknown).unwrap(),
        Frame::Unknown {
            t: Some("#labels".into())
        }
    );
    assert!(Frame::decode(&frame(json!({"op": 2}), &ipld(json!({})))).is_err());
    assert!(Frame::decode(b"\xff").is_err());
}

fn ev_rev() -> String {
    Tid::from_parts(T, 1).to_string()
}

#[test]
fn write_op_serde_roundtrip() {
    let record = ipld(json!({
        "$type": "app.bsky.feed.post",
        "text": "hi",
        "embed": {"ref": {"$link": cid_for_raw(b"img").to_string()}, "data": {"$bytes": "AQID"}},
    }));
    let ops = vec![
        WriteOp::Create {
            collection: "app.bsky.feed.post".into(),
            rkey: "3k1".into(),
            record: record.clone(),
        },
        WriteOp::Update {
            collection: "app.bsky.actor.profile".into(),
            rkey: "self".into(),
            record,
        },
        WriteOp::Delete {
            collection: "app.bsky.feed.post".into(),
            rkey: "3k0".into(),
        },
    ];
    let j = serde_json::to_value(&ops).unwrap();
    assert_eq!(j[0]["action"], "create");
    assert_eq!(j[2]["action"], "delete");
    let back: Vec<WriteOp> = serde_json::from_value(j).unwrap();
    assert_eq!(back, ops);
    let back: Vec<WriteOp> =
        pdsswarm_core::dagcbor::from_dag_cbor(&to_dag_cbor(&ops).unwrap()).unwrap();
    assert_eq!(back, ops);

    let pc = ProvisionalCommit {
        ops: vec![(ops[0].clone(), T), (ops[2].clone(), T + 1)],
        rev: Tid::from_parts(T, 2),
    };
    let back: ProvisionalCommit =
        serde_json::from_str(&serde_json::to_string(&pc).unwrap()).unwrap();
    assert_eq!(back, pc);

    let ow = vec![
        OverwrittenRecord {
            path: "app.bsky.feed.post/3k1".into(),
            cid: Some(cid_for_cbor(b"x")),
            time: T,
            side: Side::Local,
        },
        OverwrittenRecord {
            path: "app.bsky.feed.post/3k2".into(),
            cid: None,
            time: T,
            side: Side::Remote,
        },
    ];
    let j = serde_json::to_value(&ow).unwrap();
    assert_eq!(j[0]["cid"], cid_for_cbor(b"x").to_string());
    assert_eq!(j[1]["cid"], Value::Null);
    assert_eq!(j[1]["side"], "remote");
    let back: Vec<OverwrittenRecord> = serde_json::from_value(j).unwrap();
    assert_eq!(back, ow);
}
