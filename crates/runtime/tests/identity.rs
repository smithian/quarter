mod support;

use pdsswarm_runtime::identity::{DidData, DidResolver, PlcResolver, ResolveError};
use support::*;

fn fixture() -> serde_json::Value {
    let p = format!(
        "{}/tests/fixtures/plc-data.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn resolves_plc_data_shape() {
    let d = DidData::from_plc_data(&fixture()).unwrap();
    assert_eq!(d.did, "did:plc:ewvi7nxzyoun6zhxrhs64oiz");
    assert_eq!(
        d.atproto_key,
        "did:key:zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF"
    );
    assert_eq!(d.rotation_keys.len(), 2);
    assert_eq!(
        d.rotation_keys[0],
        "did:key:zDnaedvvAsDE6H3BDdBejpx9ve2Tz95cymyCAKF66JbyMh1Lt"
    );
    // The first at:// entry, not the first entry.
    assert_eq!(d.handle.as_deref(), Some("alice.example.com"));
    assert_eq!(d.pds_endpoint.as_deref(), Some("https://pds.example.com"));
    // And back: the mock serves this shape.
    assert_eq!(DidData::from_plc_data(&d.to_plc_data()).unwrap(), d);
}

#[test]
fn missing_atproto_key_is_error() {
    let mut v = fixture();
    v["verificationMethods"] = serde_json::json!({});
    assert!(matches!(
        DidData::from_plc_data(&v),
        Err(ResolveError::Malformed(_))
    ));
    let mut v = fixture();
    v.as_object_mut().unwrap().remove("rotationKeys");
    assert!(matches!(
        DidData::from_plc_data(&v),
        Err(ResolveError::Malformed(_))
    ));
}

#[tokio::test]
async fn mock_plc_update_is_seen() {
    let plc = MockPlc::start().await;
    let r = PlcResolver::new(&plc.url);
    assert!(matches!(r.resolve(DID).await, Err(ResolveError::NotFound)));
    let k = keys();
    let mut d = DidData {
        did: DID.into(),
        rotation_keys: k.rotation(),
        atproto_key: k.repo.public().to_did_key(),
        handle: Some("alice.test".into()),
        pds_endpoint: Some("https://pds.test".into()),
        services: [(
            "bsky_appview".to_string(),
            pdsswarm_runtime::identity::Service {
                ty: "BskyAppView".into(),
                endpoint: "https://appview.test".into(),
            },
        )]
        .into(),
    };
    plc.set(d.clone());
    assert_eq!(r.resolve(DID).await.unwrap(), d);
    d.handle = Some("bob.test".into());
    plc.set(d.clone());
    assert_eq!(
        r.resolve(DID).await.unwrap().handle.as_deref(),
        Some("bob.test")
    );
}
