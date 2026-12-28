//! Unit tests for `pq_das` dual-signature attestation signing, multi-epoch FFG rounds, and
//! dual-mode BLS/leanXMSS block, envelope, PTC, proposer-preferences, voluntary-exit, and VRF
//! signing in `LighthouseValidatorStore`.

use super::*;
use account_utils::eth2_keystore::KeystoreBuilder;
use account_utils::validator_definitions::{PasswordStorage, ValidatorDefinitions};
use signing_method::{PqSeeds, PqSigner};
use slot_clock::TestingSlotClock;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::{
    BeaconBlockPqDas, Checkpoint, EmptyBlock, ExecutionPayloadEnvelopePqDas, ForkName, Spec,
    is_valid_vrf_proof, xmss_verify,
};
use zeroize::Zeroizing;

type E = Spec;
type Store = LighthouseValidatorStore<TestingSlotClock, E>;

const GENESIS_VALIDATORS_ROOT: Hash256 = Hash256::repeat_byte(0x42);
const VRF_TREE_DEPTH: usize = 6;
const FIRST_LEAF: u32 = 1;

struct Harness {
    store: Arc<Store>,
    spec: Arc<ChainSpec>,
    clock: TestingSlotClock,
    _dir: TempDir,
    _runtime: TestRuntime,
}

fn pq_das_spec() -> ChainSpec {
    ForkName::PqDas.make_genesis_spec(E::default_spec())
}

fn new_pq_signer(byte: u8) -> Arc<PqSigner> {
    Arc::new(
        PqSigner::from_seeds(
            PqSeeds::new(
                Zeroizing::new([byte; 32]),
                Zeroizing::new([byte.wrapping_add(100); 32]),
            ),
            0..=(1 << 10) - 1,
            VRF_TREE_DEPTH,
        )
        .unwrap(),
    )
}

async fn write_bls_keystore(dir: &Path, keypair: &bls::Keypair) -> (std::path::PathBuf, std::path::PathBuf) {
    let keystore = KeystoreBuilder::new(keypair, b"password", "".into())
        .unwrap()
        .build()
        .unwrap();
    let ks_path = dir.join(format!("{}.json", keypair.pk.compress()));
    let pw_path = dir.join(format!("{}.pass", keypair.pk.compress()));
    std::fs::write(&ks_path, keystore.to_json_string().unwrap()).unwrap();
    std::fs::write(&pw_path, b"password").unwrap();
    (ks_path, pw_path)
}

async fn build_harness(
    has_bls: bool,
    has_pq: bool,
    pq_activation_epoch: Option<Epoch>,
    slot: u64,
) -> (Harness, PublicKeyBytes, bls::Keypair, Option<Arc<PqSigner>>) {
    let dir = tempdir().unwrap();
    let spec = Arc::new(pq_das_spec());
    let clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(0),
        Duration::from_secs(12),
    );
    clock.set_slot(slot);

    let keypair = bls::Keypair::random();
    let pubkey = keypair.pk.compress();
    let pq_signer = has_pq.then(|| new_pq_signer(0x11));

    let defs = ValidatorDefinitions::open_or_create(dir.path()).unwrap();
    let initialized_validators = InitializedValidators::from_definitions(
        defs,
        dir.path().into(),
        Default::default(),
    )
    .await
    .unwrap();
    let slashing_protection =
        SlashingDatabase::open_or_create(&dir.path().join("slashing.sqlite")).unwrap();
    slashing_protection.register_validator(pubkey).unwrap();

    let runtime = TestRuntime::default();
    let store = Arc::new(LighthouseValidatorStore::new(
        initialized_validators,
        slashing_protection,
        GENESIS_VALIDATORS_ROOT,
        spec.clone(),
        None,
        clock.clone(),
        &Config::default(),
        runtime.task_executor.clone(),
    ));

    if has_bls {
        let (ks_path, pw_path) = write_bls_keystore(dir.path(), &keypair).await;
        store
            .add_validator_keystore(
                ks_path,
                PasswordStorage::File(pw_path),
                true,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
    }
    if let Some(signer) = &pq_signer {
        store
            .initialized_validators()
            .write()
            .set_pq_signer(pubkey, signer.clone())
            .unwrap();
        store.start_izar_leaf_counters(Some(FIRST_LEAF)).unwrap();
    }
    store.set_validator_index(&pubkey, 7);
    store.set_validator_pq_activation_epoch(&pubkey, pq_activation_epoch);

    (
        Harness {
            store,
            spec,
            clock,
            _dir: dir,
            _runtime: runtime,
        },
        pubkey,
        keypair,
        pq_signer,
    )
}

#[tokio::test]
async fn dual_sig_attestation_uses_att_epoch_and_allows_multi_epoch_round() {
    let spe = E::slots_per_epoch();
    let (h, pubkey, kp, signer) = build_harness(true, true, Some(Epoch::new(5)), spe).await;
    let xmss_pk = signer.as_ref().unwrap().xmss_public_key();

    // Epoch 1 voting for FFG round target epoch 0 (`target.epoch < att_epoch`).
    let data_ep1 = AttestationData {
        slot: Slot::new(spe),
        index: 0,
        beacon_block_root: Hash256::repeat_byte(0x11),
        source: Checkpoint {
            epoch: Epoch::new(0),
            root: Hash256::repeat_byte(0x01),
        },
        target: Checkpoint {
            epoch: Epoch::new(0),
            root: Hash256::repeat_byte(0x01),
        },
    };
    let sub1 = h
        .store
        .sign_pq_das_attestation_data(pubkey, 7, 2, &data_ep1)
        .await
        .unwrap();
    assert_eq!(sub1.bls_signature.len(), 96);
    assert_eq!(sub1.xmss_signature.len(), 2264);

    let domain1 = h.spec.get_domain(
        Epoch::new(1),
        Domain::BeaconAttester,
        &h.spec.fork_at_epoch(Epoch::new(1)),
        GENESIS_VALIDATORS_ROOT,
    );
    let root1 = data_ep1.signing_root(domain1);
    let bls_sig1 = Signature::deserialize(sub1.bls_signature.as_ref()).unwrap();
    let xmss_sig1 = types::XmssSignature::from_bytes(sub1.xmss_signature.as_ref()).unwrap();
    assert!(bls_sig1.verify(&kp.pk, root1));
    assert!(xmss_verify(&xmss_pk, root1, &xmss_sig1));

    // Epoch 2 voting for the SAME FFG round target epoch 0 succeeds and advances leaf index by 1.
    h.clock.set_slot(2 * spe);
    let data_ep2 = AttestationData {
        slot: Slot::new(2 * spe),
        beacon_block_root: Hash256::repeat_byte(0x22),
        ..data_ep1.clone()
    };
    let sub2 = h
        .store
        .sign_pq_das_attestation_data(pubkey, 7, 3, &data_ep2)
        .await
        .unwrap();
    let xmss_sig2 = types::XmssSignature::from_bytes(sub2.xmss_signature.as_ref()).unwrap();
    assert_eq!(xmss_sig1.leaf_index(), FIRST_LEAF);
    assert_eq!(xmss_sig2.leaf_index(), FIRST_LEAF + 1);
}

#[tokio::test]
async fn bls_only_and_pq_only_attestation_signing() {
    let (h_bls, pk_bls, kp_bls, _) = build_harness(true, false, None, 1).await;
    let data = AttestationData {
        slot: Slot::new(1),
        index: 0,
        beacon_block_root: Hash256::repeat_byte(0xaa),
        source: Checkpoint::default(),
        target: Checkpoint::default(),
    };
    let sub_bls = h_bls
        .store
        .sign_pq_das_attestation_data(pk_bls, 7, 0, &data)
        .await
        .unwrap();
    assert_eq!(sub_bls.bls_signature.len(), 96);
    assert!(sub_bls.xmss_signature.is_empty());
    let domain = h_bls.spec.get_domain(
        Epoch::new(0),
        Domain::BeaconAttester,
        &h_bls.spec.fork_at_epoch(Epoch::new(0)),
        GENESIS_VALIDATORS_ROOT,
    );
    assert!(
        Signature::deserialize(sub_bls.bls_signature.as_ref())
            .unwrap()
            .verify(&kp_bls.pk, data.signing_root(domain))
    );

    let (h_pq, pk_pq, _, signer) = build_harness(false, true, Some(Epoch::new(0)), 1).await;
    let sub_pq = h_pq
        .store
        .sign_pq_das_attestation_data(pk_pq, 7, 0, &data)
        .await
        .unwrap();
    assert!(sub_pq.bls_signature.is_empty());
    assert_eq!(sub_pq.xmss_signature.len(), 2264);
    assert!(xmss_verify(
        &signer.unwrap().xmss_public_key(),
        data.signing_root(domain),
        &types::XmssSignature::from_bytes(sub_pq.xmss_signature.as_ref()).unwrap()
    ));
}

#[tokio::test]
async fn dual_mode_block_envelope_ptc_preferences_exit_and_vrf() {
    let slot = Slot::new(10);
    let epoch = slot.epoch(E::slots_per_epoch());
    let (h, pubkey, kp, signer) = build_harness(true, true, Some(epoch), slot.as_u64()).await;
    let xmss_pk = signer.as_ref().unwrap().xmss_public_key();
    let vrf_root = signer.as_ref().unwrap().vrf_root().unwrap();

    // PQ-active at `epoch`: VRF RANDAO reveal, XMSS block, envelope, PTC, preferences, exit.
    let vrf_proof = h.store.randao_vrf_proof(pubkey, slot).await.unwrap();
    assert!(is_valid_vrf_proof(&vrf_proof, slot, vrf_root));

    let block = BeaconBlock::<E, BlindedPayload<E>>::PqDas(BeaconBlockPqDas {
        slot,
        ..BeaconBlockPqDas::empty(&h.spec)
    });
    let signed_block = h.store.sign_abstract_block(pubkey, block.clone(), slot).await.unwrap();
    assert!(signed_block.signature_pq_das().unwrap().is_xmss());

    let mut env_pq = ExecutionPayloadEnvelopePqDas::empty();
    env_pq.payload.slot_number = slot;
    let env = ExecutionPayloadEnvelope::PqDas(env_pq);
    let signed_env = h.store.sign_execution_payload_envelope(pubkey, env).await.unwrap();
    match signed_env {
        SignedExecutionPayloadEnvelope::PqDas(e) => assert!(e.signature.is_xmss()),
        _ => panic!("expected PqDas envelope"),
    }

    let ptc_msg = h
        .store
        .sign_pq_das_payload_attestation(
            pubkey,
            PayloadAttestationData {
                slot,
                beacon_block_root: Hash256::repeat_byte(0x11),
                payload_present: true,
                blob_data_available: true,
            },
        )
        .await
        .unwrap();
    assert!(ptc_msg.signature.is_xmss());

    let prefs = h
        .store
        .sign_pq_das_proposer_preferences(
            pubkey,
            ProposerPreferences {
                proposal_slot: slot,
                ..ProposerPreferences::default()
            },
        )
        .await
        .unwrap();
    assert!(prefs.signature.is_xmss());

    let exit_pq = h
        .store
        .sign_voluntary_exit_pq_das(
            pubkey,
            VoluntaryExit {
                epoch,
                validator_index: 7,
            },
        )
        .await
        .unwrap();
    assert!(exit_pq.signature.is_xmss());
    let exit_pq_domain = h.spec.compute_domain(
        Domain::VoluntaryExit,
        h.spec.pq_das_fork_version,
        GENESIS_VALIDATORS_ROOT,
    );
    assert!(xmss_verify(
        &xmss_pk,
        exit_pq.message.signing_root(exit_pq_domain),
        &exit_pq.signature.as_xmss().unwrap()
    ));

    // Switch activation epoch into the future -> legacy BLS mode at `epoch` (including EIP-7044!).
    h.store
        .set_validator_pq_activation_epoch(&pubkey, Some(epoch + 10));
    let bls_randao = h.store.randao_reveal(pubkey, epoch).await.unwrap();
    let randao_domain = h.spec.get_domain(
        epoch,
        Domain::Randao,
        &h.spec.fork_at_epoch(epoch),
        GENESIS_VALIDATORS_ROOT,
    );
    assert!(bls_randao.verify(&kp.pk, epoch.signing_root(randao_domain)));

    let ptc_bls = h
        .store
        .sign_pq_das_payload_attestation(
            pubkey,
            PayloadAttestationData {
                slot,
                beacon_block_root: Hash256::repeat_byte(0x22),
                payload_present: false,
                blob_data_available: false,
            },
        )
        .await
        .unwrap();
    assert!(ptc_bls.signature.is_bls());

    let exit_bls = h
        .store
        .sign_voluntary_exit_pq_das(
            pubkey,
            VoluntaryExit {
                epoch,
                validator_index: 7,
            },
        )
        .await
        .unwrap();
    assert!(exit_bls.signature.is_bls());
    let capella_domain = h.spec.compute_domain(
        Domain::VoluntaryExit,
        h.spec.capella_fork_version,
        GENESIS_VALIDATORS_ROOT,
    );
    assert!(
        exit_bls
            .signature
            .as_bls()
            .unwrap()
            .verify(&kp.pk, exit_bls.message.signing_root(capella_domain))
    );
}
