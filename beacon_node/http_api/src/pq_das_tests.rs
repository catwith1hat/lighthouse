//! End-to-end HTTP API tests for `pq_das` dual-signature attestation submission (JSON & SSZ),
//! CL signature selection, P2P broadcast, pool retrieval, and `single_attestation` SSE emission.

use crate::test_utils::InteractiveTester;
use beacon_chain::{
    BeaconChain, events::ServerSentEventHandler, test_utils::EphemeralHarnessType,
    test_utils::HARNESS_GENESIS_TIME,
};
use eth2::types::{EventKind, IndexedErrorMessage};
use lighthouse_network::PubsubMessage;
use network::NetworkMessage;
use reqwest::StatusCode;
use ssz::Encode;
use bls::Keypair;
use types::{
    AttestationData, Bytes40, ConsensusSignature, Domain, Epoch, EthSpec, ForkName, Hash256,
    MinimalEthSpec, SignedRoot, SingleAttestationPqDas, SingleAttestationSubmissionPqDas, Slot,
    test_utils::generate_deterministic_keypairs, xmss_sign,
};
use xmss::XmssSecretKey;

type E = MinimalEthSpec;

async fn setup_pq_das_http_tester() -> (
    InteractiveTester<E>,
    Vec<Keypair>,
    XmssSecretKey,
    usize,
    u64,
    usize,
    u64,
) {
    let spec = ForkName::PqDas.make_genesis_spec(E::default_spec());
    let keypairs = generate_deterministic_keypairs(64);
    let mut state = genesis::InteropGenesisBuilder::<E>::default()
        .set_alternating_eth1_withdrawal_credentials()
        .build_genesis_state(
            &keypairs,
            HARNESS_GENESIS_TIME,
            Hash256::repeat_byte(0x77),
            &spec,
        )
        .unwrap();
    state.build_caches(&spec).unwrap();

    // Pick two actual committee members at slot 0: make the first PQ-active and keep the second BLS.
    let slot = Slot::new(0);
    let committee_0 = state.get_beacon_committee(slot, 0).unwrap();
    let pq_idx = committee_0.committee[0];
    let bls_idx = committee_0.committee[1];
    let pq_ci = 0u64;
    let bls_ci = 0u64;
    let pq_sk = XmssSecretKey::from_seed_pruned(&[0x42; 32], 0..=31).unwrap();
    {
        let v = state.get_validator_mut(pq_idx).unwrap();
        v.pq_pubkey = Bytes40::from(pq_sk.public_key().to_bytes());
        v.pq_activation_epoch = Some(Epoch::new(0));
    }

    let keypairs_clone = keypairs.clone();
    let tester = InteractiveTester::<E>::new_with_initializer_and_mutator(
        Some(spec),
        64,
        Some(Box::new(move |builder| {
            builder
                .mock_execution_layer()
                .keypairs(keypairs_clone)
                .genesis_state_ephemeral_store(state)
        })),
        Some(Box::new(|b| {
            b.event_handler(Some(ServerSentEventHandler::new_with_capacity(64)))
        })),
        crate::Config::default(),
        false,
        beacon_chain::custody_context::NodeCustodyType::Supernode,
    )
    .await;

    (tester, keypairs, pq_sk, pq_idx, pq_ci, bls_idx, bls_ci)
}

fn sign_bls(chain: &BeaconChain<EphemeralHarnessType<E>>, data: &AttestationData, kp: &Keypair) -> Vec<u8> {
    let att_epoch = data.slot.epoch(E::slots_per_epoch());
    let domain = chain.spec.get_domain(
        att_epoch,
        Domain::BeaconAttester,
        &chain.spec.fork_at_epoch(att_epoch),
        chain.genesis_validators_root,
    );
    kp.sk.sign(data.signing_root(domain)).serialize().to_vec()
}

fn sign_xmss(
    chain: &BeaconChain<EphemeralHarnessType<E>>,
    data: &AttestationData,
    sk: &XmssSecretKey,
    leaf: u32,
) -> Vec<u8> {
    let att_epoch = data.slot.epoch(E::slots_per_epoch());
    let domain = chain.spec.get_domain(
        att_epoch,
        Domain::BeaconAttester,
        &chain.spec.fork_at_epoch(att_epoch),
        chain.genesis_validators_root,
    );
    xmss_sign(sk, data.signing_root(domain), leaf)
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn pop_published_att(
    tester: &mut InteractiveTester<E>,
) -> Option<SingleAttestationPqDas> {
    while let Ok(msg) = tester.network_rx.network_recv.try_recv() {
        if let NetworkMessage::Publish { messages } = msg {
            for pubsub in messages {
                if let PubsubMessage::AttestationPqDas(boxed) = pubsub {
                    return Some(boxed.1);
                }
            }
        }
    }
    None
}

#[tokio::test]
async fn post_attestations_v2_pq_das_json_and_ssz_dual_sig_selection() {
    let (mut tester, keypairs, pq_sk, pq_idx, pq_ci, bls_idx, bls_ci) =
        setup_pq_das_http_tester().await;
    let chain = tester.harness.chain.clone();
    let mut sse_rx = chain
        .event_handler
        .as_ref()
        .unwrap()
        .subscribe_single_attestation();
    let data = chain
        .produce_unaggregated_attestation(Slot::new(0), 0)
        .unwrap()
        .data()
        .clone();

    let pq_xmss = sign_xmss(&chain, &data, &pq_sk, 1);
    let bls_sig = sign_bls(&chain, &data, &keypairs[bls_idx]);
    let garbage_bls = vec![0xdd; 96];
    let garbage_xmss = vec![0xee; 2264];

    // 1. JSON dual-sig for PQ-active validator (garbage BLS ignored, XMSS selected & broadcast).
    let pq_sub = SingleAttestationSubmissionPqDas::new(
        pq_ci,
        pq_idx as u64,
        data.clone(),
        Some(&garbage_bls),
        Some(&pq_xmss),
    )
    .unwrap();
    tester
        .client
        .post_beacon_pool_attestations_pq_das(&[pq_sub.clone()], ForkName::PqDas)
        .await
        .unwrap();

    let published_pq = pop_published_att(&mut tester).expect("PQ attestation published");
    assert_eq!(published_pq.attester_index, pq_idx as u64);
    assert!(published_pq.signature.is_xmss());
    assert_eq!(published_pq.signature.as_bytes(), pq_xmss.as_slice());
    assert_eq!(
        sse_rx.try_recv().unwrap(),
        EventKind::SingleAttestationPqDas(Box::new(published_pq.clone()))
    );

    // 2. SSZ dual-sig for BLS-active validator (garbage XMSS ignored, BLS selected & broadcast).
    let bls_sub = SingleAttestationSubmissionPqDas::new(
        bls_ci,
        bls_idx as u64,
        data.clone(),
        Some(&bls_sig),
        Some(&garbage_xmss),
    )
    .unwrap();
    tester
        .client
        .post_beacon_pool_attestations_pq_das_ssz(&[bls_sub], ForkName::PqDas)
        .await
        .unwrap();

    let published_bls = pop_published_att(&mut tester).expect("BLS attestation published");
    assert_eq!(published_bls.attester_index, bls_idx as u64);
    assert!(published_bls.signature.is_bls());
    assert_eq!(published_bls.signature.as_bytes(), bls_sig.as_slice());
    assert_eq!(
        sse_rx.try_recv().unwrap(),
        EventKind::SingleAttestationPqDas(Box::new(published_bls.clone()))
    );

    // 3. GET /eth/v2/beacon/pool/attestations returns both canonical SingleAttestationPqDas.
    let get_url = format!(
        "{}/eth/v2/beacon/pool/attestations",
        tester.client.server().to_string().trim_end_matches('/')
    );
    let resp = reqwest::get(&get_url).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("Eth-Consensus-Version")
            .and_then(|v| v.to_str().ok()),
        Some("pq_das")
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    let pool_items: Vec<SingleAttestationPqDas> =
        serde_json::from_value(body["data"].clone()).unwrap();
    assert_eq!(pool_items.len(), 2);
}

#[tokio::test]
async fn post_attestations_v2_pq_das_rejects_missing_and_reports_partial_batch() {
    let (mut tester, keypairs, pq_sk, pq_idx, pq_ci, bls_idx, bls_ci) =
        setup_pq_das_http_tester().await;
    let chain = tester.harness.chain.clone();
    let data = chain
        .produce_unaggregated_attestation(Slot::new(0), 0)
        .unwrap()
        .data()
        .clone();
    let pq_xmss = sign_xmss(&chain, &data, &pq_sk, 1);
    let bls_sig = sign_bls(&chain, &data, &keypairs[bls_idx]);

    let post_url = format!(
        "{}/eth/v2/beacon/pool/attestations",
        tester.client.server().to_string().trim_end_matches('/')
    );
    let http = reqwest::Client::new();

    // Missing required XMSS for PQ-active validator -> 400 IndexedErrorMessage.
    let bls_only_pq = SingleAttestationSubmissionPqDas::new(
        pq_ci,
        pq_idx as u64,
        data.clone(),
        Some(&vec![0x11; 96]),
        None,
    )
    .unwrap();
    let resp = http
        .post(&post_url)
        .header("Eth-Consensus-Version", "pq_das")
        .json(&[bls_only_pq])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: IndexedErrorMessage = resp.json().await.unwrap();
    assert_eq!(err.failures.len(), 1);
    assert_eq!(err.failures[0].index, 0);

    // Partial-failure JSON batch: index 0 valid PQ, index 1 invalid (XMSS-only for BLS validator).
    let valid_pq = SingleAttestationSubmissionPqDas::new(
        pq_ci,
        pq_idx as u64,
        data.clone(),
        None,
        Some(&pq_xmss),
    )
    .unwrap();
    let xmss_only_bls = SingleAttestationSubmissionPqDas::new(
        bls_ci,
        bls_idx as u64,
        data.clone(),
        None,
        Some(&vec![0x22; 2264]),
    )
    .unwrap();
    let resp = http
        .post(&post_url)
        .header("Eth-Consensus-Version", "pq_das")
        .json(&[valid_pq, xmss_only_bls])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: IndexedErrorMessage = resp.json().await.unwrap();
    assert_eq!(err.failures.len(), 1);
    assert_eq!(err.failures[0].index, 1);
    // Index 0 was still published and stored!
    assert_eq!(
        pop_published_att(&mut tester).unwrap().attester_index,
        pq_idx as u64
    );
    assert_eq!(chain.single_attestation_pool_pq_das.read().num_signatures(), 1);

    // Partial-failure SSZ batch: index 0 valid BLS, index 1 empty signatures.
    let valid_bls = SingleAttestationSubmissionPqDas::new(
        bls_ci,
        bls_idx as u64,
        data.clone(),
        Some(&bls_sig),
        None,
    )
    .unwrap();
    let empty_sig = SingleAttestationSubmissionPqDas {
        committee_index: bls_ci,
        attester_index: bls_idx as u64,
        data,
        bls_signature: Default::default(),
        xmss_signature: Default::default(),
    };
    let resp = http
        .post(&post_url)
        .header("Content-Type", "application/octet-stream")
        .header("Eth-Consensus-Version", "pq_das")
        .body(vec![valid_bls, empty_sig].as_ssz_bytes())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: IndexedErrorMessage = resp.json().await.unwrap();
    assert_eq!(err.failures.len(), 1);
    assert_eq!(err.failures[0].index, 1);
    assert_eq!(
        pop_published_att(&mut tester).unwrap().attester_index,
        bls_idx as u64
    );
    assert_eq!(chain.single_attestation_pool_pq_das.read().num_signatures(), 2);

    // Sanity check invalid length JSON submission -> 400 IndexedErrorMessage.
    let bad_json = serde_json::json!([{
        "committee_index": "0",
        "attester_index": "0",
        "data": {
            "slot": "0",
            "index": "0",
            "beacon_block_root": Hash256::ZERO,
            "source": { "epoch": "0", "root": Hash256::ZERO },
            "target": { "epoch": "0", "root": Hash256::ZERO },
        },
        "bls_signature": format!("0x{}", hex::encode([0u8; 10])),
    }]);
    let resp = http
        .post(&post_url)
        .header("Eth-Consensus-Version", "pq_das")
        .json(&bad_json)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: IndexedErrorMessage = resp.json().await.unwrap();
    assert_eq!(err.failures.len(), 1);
    assert_eq!(err.failures[0].index, 0);
}

#[allow(dead_code)]
fn _keep_consensus_sig_import(_: ConsensusSignature) {}
