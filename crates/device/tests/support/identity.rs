//! A device with a real did:plc in a `MockPlc`: genesis signed by the vault's rotation
//! key, with a software recovery key last.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::{did_for_genesis, sign_op, PlcService, SignedOp, UnsignedOp};
use pdsswarm_device::attach::DidInfo;
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::identity::{Ctx, TxtLookup};
use pdsswarm_device::lease_driver::LeaseDriver;
use pdsswarm_device::plc::{Gate, PlcClient};
use pdsswarm_device::recovery::{RecoveryKey, SoftRecovery};
use pdsswarm_device::replica::Replica;
use pdsswarm_device::store::{IdentityState, Store};
use pdsswarm_device::tty::Tty;
use pdsswarm_device::vault::Vault;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::testkit::{self, MockPlc, TestRuntime};

use super::{clock, Dev, DEVICE_ID};

pub const HANDLE: &str = "alice.test";

/// TXT answers for handle checks: none, unless set.
#[derive(Default)]
pub struct Txt(pub Mutex<BTreeMap<String, Vec<String>>>);

impl TxtLookup for Txt {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> futures::future::BoxFuture<'a, Result<Vec<String>, String>> {
        let v = self
            .0
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(v) })
    }
}

pub struct World {
    pub clock: Arc<FakeClock>,
    pub plc: Arc<MockPlc>,
    pub dev: Dev,
    pub vault: Arc<Vault>,
    pub store: Arc<Mutex<Store>>,
    pub recovery: SoftRecovery,
    pub recovery_key: SigningKey,
    pub txt: Arc<Txt>,
    pub did: String,
}

pub fn recovery_key() -> SigningKey {
    SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap()
}

/// The genesis this world's DID derives from.
pub fn genesis(vault: &Vault, recovery: &str) -> SignedOp {
    let k = vault.public_keys();
    let op = UnsignedOp {
        rotation_keys: vec![k.rotation, recovery.to_string()],
        verification_methods: [("atproto".to_string(), k.repo)].into(),
        also_known_as: vec![format!("at://{HANDLE}")],
        services: [(
            "atproto_pds".to_string(),
            PlcService {
                kind: "AtprotoPersonalDataServer".into(),
                endpoint: format!("https://{}", testkit::HOSTNAME),
            },
        )]
        .into(),
        prev: None,
    };
    sign_op(op, &*vault.rotation_signer("test genesis")).unwrap()
}

impl World {
    /// A vault and a store with no DID yet; the directory is empty.
    pub async fn bare() -> World {
        let clock = clock();
        let plc = Arc::new(MockPlc::start_with_clock(clock.clone()).await);
        World::device(clock, plc, String::new())
    }

    /// Another device on the same directory and clock: a new vault and an empty store,
    /// for the same DID.
    pub fn sibling(&self) -> World {
        World::device(self.clock.clone(), self.plc.clone(), self.did.clone())
    }

    fn device(clock: Arc<FakeClock>, plc: Arc<MockPlc>, did: String) -> World {
        let dev = Dev::new(clock.clone());
        let vault = Arc::new(
            Vault::open(
                &dev.dir.path().join("vault"),
                dev.secrets.clone(),
                dev.hw.clone(),
            )
            .unwrap(),
        );
        let store = Arc::new(Mutex::new(
            Store::open(&dev.dir.path().join("state")).unwrap(),
        ));
        let recovery_key = recovery_key();
        World {
            clock,
            plc,
            dev,
            vault,
            store,
            recovery: SoftRecovery::new(recovery_key.clone()),
            recovery_key,
            txt: Arc::new(Txt::default()),
            did,
        }
    }

    /// The DID's keys as the store's identity state has them.
    pub fn info(&self) -> DidInfo {
        let id = self.identity().unwrap();
        DidInfo {
            did: id.did,
            rotation_keys: id.rotation_keys,
            atproto_key: id.atproto_key,
        }
    }

    /// A lease driver and follower over this store for the runtime behind `client`, as
    /// the daemon makes them; the follower checks `#identity` in the mock directory.
    pub fn driver(&self, client: Arc<RuntimeClient>) -> Arc<LeaseDriver> {
        let plc = PlcClient::new(self.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
        let replica = Arc::new(
            Replica::new(
                self.store.clone(),
                client.clone(),
                self.vault.repo_signer().public(),
                self.clock.clone(),
            )
            .with_directory(plc, self.vault.clone()),
        );
        Arc::new(
            LeaseDriver::new(
                self.vault.clone(),
                self.store.clone(),
                client,
                replica,
                self.clock.clone(),
                LeaseConfig::default(),
                DEVICE_ID,
                self.info().rotation_keys,
            )
            .unwrap(),
        )
    }

    /// A new process: the vault and the store read again from disk.
    pub fn reopen(&mut self) {
        self.vault = Arc::new(
            Vault::open(
                &self.dev.dir.path().join("vault"),
                self.dev.secrets.clone(),
                self.dev.hw.clone(),
            )
            .unwrap(),
        );
        self.store = Arc::new(Mutex::new(
            Store::open(&self.dev.dir.path().join("state")).unwrap(),
        ));
    }

    /// The DID made in the directory, and the store's identity state for it.
    pub async fn new() -> World {
        let mut w = World::bare().await;
        let g = genesis(&w.vault, &w.recovery.did_key());
        w.did = did_for_genesis(&g).unwrap();
        w.plc_client().submit(&w.did, &g).await.unwrap();
        let state = IdentityState {
            did: w.did.clone(),
            rotation_keys: g.op.rotation_keys.clone(),
            atproto_key: w.vault.public_keys().repo,
            handle: Some(HANDLE.into()),
            recovery_key: Some(w.recovery.did_key()),
        };
        w.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.set_identity_state(&state))
            .unwrap();
        w
    }

    pub fn plc_client(&self) -> PlcClient {
        PlcClient::new(self.plc.url.parse().unwrap(), Gate::Loopback).unwrap()
    }

    pub fn ctx(&self, runtime: Option<Arc<RuntimeClient>>) -> Ctx {
        self.ctx_with(runtime, None)
    }

    pub fn ctx_with(&self, runtime: Option<Arc<RuntimeClient>>, tty: Option<Arc<dyn Tty>>) -> Ctx {
        Ctx {
            store: self.store.clone(),
            vault: self.vault.clone(),
            plc: self.plc_client(),
            runtime,
            tty,
            txt: self.txt.clone(),
            clock: self.clock.clone(),
            lease: None,
            password_hash: None,
        }
    }

    pub fn identity(&self) -> Option<IdentityState> {
        self.store.lock().unwrap().identity_state().unwrap()
    }

    pub fn journal(&self) -> Option<pdsswarm_device::store::Journal> {
        self.store.lock().unwrap().journal().unwrap()
    }

    /// A runtime on a fresh bucket that resolves this DID from the mock directory.
    pub async fn runtime(&self) -> TestRuntime {
        testkit::spawn_resolving(&self.plc, &self.did, self.clock.clone(), Bucket::memory()).await
    }

    pub fn client(&self, rt: &TestRuntime) -> Arc<RuntimeClient> {
        Arc::new(RuntimeClient::new(
            &rt.url,
            &rt.hostname,
            &self.did,
            DEVICE_ID,
            self.vault.control_signer().into(),
            self.clock.clone() as Arc<dyn Clock>,
        ))
    }
}
