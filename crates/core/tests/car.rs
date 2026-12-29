use pdsswarm_core::car::{read_car, write_car, CarError};
use pdsswarm_core::dagcbor::{cid_for_cbor, sha256_multihash, to_dag_cbor, RAW};
use pdsswarm_core::Cid;

fn blocks(n: u64) -> Vec<(Cid, Vec<u8>)> {
    (0..n)
        .map(|i| {
            let b = to_dag_cbor(&format!("block {i}")).unwrap();
            (cid_for_cbor(&b), b)
        })
        .collect()
}

#[test]
fn roundtrip_preserves_roots_and_blocks() {
    let mut bs = blocks(5);
    // A raw (blob) block and a large block whose length needs a multi-byte varint.
    let blob = vec![0xabu8; 300];
    bs.push((Cid::new_v1(RAW, sha256_multihash(&blob)), blob));
    let roots = vec![bs[0].0, bs[3].0];
    let car = write_car(&roots, bs.clone());
    let (r, b) = read_car(&car).unwrap();
    assert_eq!(r, roots);
    assert_eq!(b, bs);
    // An empty CAR with no roots is fine too.
    assert_eq!(read_car(&write_car(&[], vec![])).unwrap(), (vec![], vec![]));
}

#[test]
fn header_is_canonical_dag_cbor() {
    let bs = blocks(1);
    let car = write_car(&[bs[0].0], bs.clone());
    // varint(header len) then {"roots": [cid], "version": 1}
    let hdr_len = car[0] as usize;
    assert!(hdr_len < 0x80);
    #[derive(serde::Serialize)]
    struct H {
        version: u64,
        roots: Vec<Cid>,
    }
    let want = to_dag_cbor(&H {
        version: 1,
        roots: vec![bs[0].0],
    })
    .unwrap();
    assert_eq!(&car[1..1 + hdr_len], &want[..]);
}

#[test]
fn read_rejects_tampered_block() {
    let bs = blocks(3);
    let mut car = write_car(&[bs[0].0], bs.clone());
    let last = car.len() - 1;
    car[last] ^= 0x01;
    assert_eq!(read_car(&car), Err(CarError::HashMismatch(bs[2].0)));
}

#[test]
fn read_rejects_truncated() {
    let bs = blocks(3);
    let car = write_car(&[bs[0].0], bs);
    for cut in [0, 1, 5, car.len() / 2, car.len() - 1] {
        assert!(read_car(&car[..cut]).is_err(), "cut at {cut}");
    }
    assert_eq!(read_car(&car[..car.len() - 1]), Err(CarError::Truncated));
}

#[test]
fn read_rejects_bad_header() {
    #[derive(serde::Serialize)]
    struct H {
        version: u64,
        roots: Vec<Cid>,
    }
    let hdr = to_dag_cbor(&H {
        version: 2,
        roots: vec![],
    })
    .unwrap();
    let mut car = vec![hdr.len() as u8];
    car.extend(hdr);
    assert_eq!(read_car(&car), Err(CarError::UnsupportedVersion(2)));
    let junk = [3u8, 0xff, 0xff, 0xff];
    assert!(matches!(read_car(&junk), Err(CarError::BadHeader(_))));
    // A varint that never ends.
    assert!(read_car(&[0x80u8; 12]).is_err());
}

#[test]
fn read_rejects_overlong_varints() {
    // LOW-5: unsigned varints must be minimally encoded (multiformats unsigned-varint),
    // so each length has one encoding.
    let bs = blocks(2);
    let car = write_car(&[bs[0].0], bs);
    let hdr_len = car[0];
    assert!(hdr_len < 0x80, "a one-byte header length");
    // The same length with a redundant continuation byte: 0x80|len, 0x00.
    let mut padded = vec![hdr_len | 0x80, 0x00];
    padded.extend_from_slice(&car[1..]);
    assert_eq!(read_car(&padded), Err(CarError::BadVarint));
    assert!(read_car(&car).is_ok());
    // A single 0x00 is the minimal encoding of 0, not an overlong one: a zero-length
    // section reads as a varint and then fails on what it holds.
    let mut empty_block = car.clone();
    empty_block.push(0x00);
    assert_eq!(read_car(&empty_block), Err(CarError::BadCid));
    assert!(matches!(read_car(&[0x00]), Err(CarError::BadHeader(_))));
}
