//! End-to-end integration tests for `pq_das` block production, secret VRF-audited PQ-first
//! attestation packing, dual-mode BLS/leanXMSS block/envelope/slashing/exit/bid gossip
//! verification, and mock EL `0x05`/`0x06` execution request round-trips.

use super::*;
use crate::observed_operations::ObservationOutcome;
use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME};
use crate::{
    AvailabilityProcessingStatus, BlockError, InvalidSignature, NotifyExecutionLayer,
    payload_envelope_verification::EnvelopeSource,
};
use ssz_types::ProgressiveVariableList;
use state_processing::per_block_processing::pq_das::compute_audited_committee_index;
use types::test_utils::generate_deterministic_keypairs;
use types::{
    Address, AttestationData, AttesterSlashing, BeaconBlockHeader, BlockImportSource,
    BuilderPqDas, Bytes40, ChainSpec, Checkpoint, Domain, Epoch, ExecutionRequests, ForkName,
    IndexedAttestationPqDas, MinimalEthSpec, ProposerPreferences, ProposerSlashingPqDas,
    SignedBeaconBlockHeaderPqDas, SignedExecutionPayloadBidPqDas,
    SignedProposerPreferencesPqDas, SignedRoot, SingleAttestationPqDas,
    ValidatorPqRegistrationRequestPqDas, VoluntaryExit, VrfProof, VrfRoot,
    compute_vrf_proof_root, xmss_sign,
};

type E = MinimalEthSpec;
type H = BeaconChainHarness<EphemeralHarnessType<E>>;

/// Deterministic VRF proof over the first 16 slots with zero sibling roots above them.
fn vrf_proof(slot: Slot) -> VrfProof {
    use types::{compute_vrf_leaf, hash_vrf_nodes};
    let mut layer = (0..16)
        .map(|i| compute_vrf_leaf(&Bytes40::ZERO, i))
        .collect::<Vec<_>>();
    let mut proof = VrfProof::default();
    for level in 0..4 {
        proof[level + 1] = layer[(slot.as_usize() >> level) ^ 1];
        layer = layer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_vrf_nodes(left, right))
            .collect();
    }
    proof
}

fn vrf_root() -> VrfRoot {
    let slot = Slot::new(1);
    compute_vrf_proof_root(&vrf_proof(slot), slot).unwrap()
}

fn pq_das_harness(
    num_validators: usize,
    pq_validators: &[usize],
) -> (H, Vec<bls::Keypair>, Vec<xmss::XmssSecretKey>) {
    let spec = ForkName::PqDas.make_genesis_spec(E::default_spec());
    let keypairs = generate_deterministic_keypairs(num_validators);
    let xmss_keys: Vec<xmss::XmssSecretKey> = (1..=num_validators)
        .map(|seed| xmss::XmssSecretKey::from_seed_pruned(&[seed as u8; 32], 0..=31).unwrap())
        .collect();
    let root = vrf_root();

    let mut deposit_tree =
        state_processing::common::DepositDataTree::create(&[], 0, types::DEPOSIT_TREE_DEPTH);
    let mut deposits = Vec::with_capacity(num_validators);
    for (i, kp) in keypairs.iter().enumerate() {
        let mut creds = [0u8; 32];
        creds[0] = 0x01;
        creds[31] = (i as u8).wrapping_add(1);
        let mut data = types::DepositData {
            pubkey: kp.pk.compress(),
            withdrawal_credentials: Hash256::from(creds),
            amount: 32_000_000_000,
            signature: bls::SignatureBytes::empty(),
        };
        data.signature = data.create_signature(&kp.sk, &spec);
        deposit_tree.push_leaf(data.tree_hash_root()).unwrap();
        let (_, proof) = deposit_tree.generate_proof(i).unwrap();
        deposits.push(types::Deposit {
            proof: ssz_types::FixedVector::new(proof).unwrap(),
            data,
        });
    }
    let mut state: BeaconState<E> = state_processing::genesis::initialize_beacon_state_from_eth1(
        Hash256::repeat_byte(0x42),
        HARNESS_GENESIS_TIME,
        deposits,
        None,
        &spec,
    )
    .unwrap();
    assert_eq!(state.fork_name_unchecked(), ForkName::PqDas);

    for &idx in pq_validators {
        let v = state.get_validator_mut(idx).unwrap();
        v.vrf_root = root;
        v.pq_pubkey = Bytes40::from(xmss_keys[idx].public_key().to_bytes());
        v.pq_activation_epoch = Some(E::genesis_epoch());
    }
    *state.genesis_validators_root_mut() = state.update_validators_tree_hash_cache().unwrap();

    let genesis_hash = execution_layer::test_utils::generate_genesis_block(Default::default(), 0)
        .unwrap()
        .block_hash;
    *state.latest_block_hash_mut().unwrap() = genesis_hash;
    let bid = state.latest_execution_payload_bid_mut().unwrap();
    bid.parent_block_hash = genesis_hash;
    bid.execution_requests_root = ExecutionRequestsPqDas::<E>::default().tree_hash_root();
    state.latest_block_header_mut().body_root =
        state_processing::genesis::genesis_block(&state, &spec)
            .unwrap()
            .body_root();
    state.build_caches(&spec).unwrap();

    let harness = H::builder(E::default())
        .spec(spec.into())
        .keypairs(keypairs.clone())
        .node_custody_type(crate::custody_context::NodeCustodyType::Supernode)
        .genesis_state_ephemeral_store(state)
        .mock_execution_layer()
        .build();
    harness.advance_slot();
    (harness, keypairs, xmss_keys)
}

fn randao_for_proposer(
    state: &BeaconState<E>,
    proposer_idx: usize,
    slot: Slot,
    bls_keys: &[bls::Keypair],
    spec: &ChainSpec,
) -> types::RandaoReveal {
    let epoch = slot.epoch(E::slots_per_epoch());
    if state.get_validator(proposer_idx).unwrap().is_pq_validator(epoch) {
        types::RandaoReveal::VrfProof(vrf_proof(slot))
    } else {
        let domain = spec.get_domain(
            epoch,
            Domain::Randao,
            &state.fork(),
            state.genesis_validators_root(),
        );
        types::RandaoReveal::Signature(bls_keys[proposer_idx].sk.sign(epoch.signing_root(domain)))
    }
}

fn sign_consensus_for_validator(
    state: &BeaconState<E>,
    validator_idx: usize,
    epoch: Epoch,
    signing_root: Hash256,
    bls_keys: &[bls::Keypair],
    xmss_keys: &[xmss::XmssSecretKey],
    leaf: xmss::LeafIndex,
) -> ConsensusSignature {
    if state.get_validator(validator_idx).unwrap().is_pq_validator(epoch) {
        ConsensusSignature::from_xmss(&xmss_sign(&xmss_keys[validator_idx], signing_root, leaf).unwrap())
    } else {
        ConsensusSignature::from_bls(&bls_keys[validator_idx].sk.sign(signing_root))
    }
}

#[tokio::test]
async fn pq_das_e2e_produce_verify_import_hybrid_blocks_envelopes_and_pq_first_packing() {
    let pq_indices: Vec<usize> = (0..16).collect();
    let (harness, bls_keys, xmss_keys) = pq_das_harness(32, &pq_indices);
    let spec = harness.spec.clone();
    let chain = &harness.chain;

    let expected_genesis = *harness.get_current_state().latest_block_hash().unwrap();
    assert!(matches!(
        chain.check_genesis_execution_payload_is_correct().await.unwrap(),
        crate::bellatrix_readiness::GenesisExecutionPayloadStatus::Correct(hash)
            if hash == expected_genesis
    ));

    // Produce, verify, and import slot 1 (with a 0x05 ValidatorPqRegistrationRequest from mock EL).
    let slot1 = Slot::new(1);
    harness.set_current_slot(slot1);
    let mut pre1 = harness.get_current_state();
    complete_state_advance(&mut pre1, None, slot1, None, &spec).unwrap();
    pre1.build_caches(&spec).unwrap();
    let proposer1 = pre1.get_beacon_proposer_index(slot1, &spec).unwrap();
    let parent_root1 = *pre1.get_block_root(slot1 - 1).unwrap();
    let parent_env1 = chain
        .store
        .get_payload_envelope_summary(&parent_root1)
        .unwrap()
        .map(Arc::new);
    let status1 = chain.canonical_head.cached_head().head_payload_status();

    let reg_req = ValidatorPqRegistrationRequestPqDas {
        source_address: Address::repeat_byte(0x05),
        validator_pubkey: bls_keys[20].pk.compress(),
        pq_data: ssz_types::FixedVector::new(vec![0xaa; 80]).unwrap(),
    };
    let mock_requests = ExecutionRequests::PqDas(ExecutionRequestsPqDas {
        validator_pq_registrations: ProgressiveVariableList::new(vec![reg_req]).unwrap(),
        ..Default::default()
    });
    harness
        .mock_execution_layer
        .as_ref()
        .unwrap()
        .server
        .execution_block_generator()
        .set_next_execution_requests(mock_requests);

    let randao1 = randao_for_proposer(&pre1, proposer1, slot1, &bls_keys, &spec);
    let (block1, _, _, _, Some((envelope1, _, _)), _) = chain
        .produce_block_on_state_gloas(
            pre1.clone(),
            None,
            parent_root1,
            status1,
            parent_env1,
            slot1,
            randao1,
            GraffitiSettings::new(None, None),
            ProduceBlockVerification::VerifyRandao,
            eth2::types::BuilderConfig::empty(),
        )
        .await
        .unwrap()
    else {
        panic!("missing local pq_das envelope");
    };

    let prop_domain = spec.get_domain(
        slot1.epoch(E::slots_per_epoch()),
        Domain::BeaconProposer,
        &pre1.fork(),
        pre1.genesis_validators_root(),
    );
    let block1_sig = sign_consensus_for_validator(
        &pre1,
        proposer1,
        slot1.epoch(E::slots_per_epoch()),
        block1.signing_root(prop_domain),
        &bls_keys,
        &xmss_keys,
        0,
    );
    let signed_block1 = SignedBeaconBlock::from_block_pq_das(block1, block1_sig).unwrap();

    // Forged proposer signature must be rejected on gossip verification.
    let mut forged = signed_block1.clone();
    let SignedBeaconBlock::PqDas(ref mut inner) = forged else {
        unreachable!()
    };
    inner.signature = ConsensusSignature::empty();
    let err = chain
        .verify_block_for_gossip(Arc::new(forged))
        .await
        .expect_err("empty signature must fail");
    assert!(matches!(
        *err.error,
        BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
    ));

    let block1_arc = Arc::new(signed_block1);
    let root1 = block1_arc.canonical_root();
    let verified1 = chain.verify_block_for_gossip(block1_arc.clone()).await.unwrap();
    chain
        .process_block(
            root1,
            verified1,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    harness.process_gossip_columns(&block1_arc, None).await;

    let ExecutionPayloadEnvelope::PqDas(env1_msg) = Arc::unwrap_or_clone(envelope1) else {
        panic!("expected PqDas envelope");
    };
    assert_eq!(env1_msg.execution_requests.validator_pq_registrations.len(), 1);
    let builder_domain = spec.get_domain(
        slot1.epoch(E::slots_per_epoch()),
        Domain::BeaconBuilder,
        &pre1.fork(),
        pre1.genesis_validators_root(),
    );
    let env1_sig = sign_consensus_for_validator(
        &pre1,
        proposer1,
        slot1.epoch(E::slots_per_epoch()),
        env1_msg.signing_root(builder_domain),
        &bls_keys,
        &xmss_keys,
        1,
    );
    let signed_env1 =
        SignedExecutionPayloadEnvelope::PqDas(SignedExecutionPayloadEnvelopePqDas {
            message: env1_msg,
            signature: env1_sig,
        });
    let verified_env1 = chain
        .verify_envelope_for_gossip(Arc::new(signed_env1), EnvelopeSource::Gossip)
        .await
        .unwrap();
    let status = chain
        .process_execution_payload_envelope(
            root1,
            verified_env1,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    assert!(matches!(status, AvailabilityProcessingStatus::Imported(_, r) if r == root1));
    chain.recompute_head_at_current_slot().await;
    assert_eq!(chain.canonical_head.cached_head().head_block_root(), root1);

    // Build a mixed pool at slot 1 and verify PQ-first packing & audited-committee exclusion.
    let slot2 = Slot::new(2);
    harness.set_current_slot(slot2);
    let mut pre2 = harness.get_current_state();
    complete_state_advance(&mut pre2, None, slot2, None, &spec).unwrap();
    pre2.build_caches(&spec).unwrap();
    let proposer2 = pre2.get_beacon_proposer_index(slot2, &spec).unwrap();
    let reveal2 = randao_for_proposer(&pre2, proposer2, slot2, &bls_keys, &spec);
    let randao_pq2 = match &reveal2 {
        types::RandaoReveal::Signature(s) => RandaoRevealPqDas::from_bls(s),
        types::RandaoReveal::VrfProof(p) => RandaoRevealPqDas::from_vrf(p),
    };
    let audit_seed2 = compute_audit_seed_for_production(&pre2, proposer2, &randao_pq2).unwrap();
    let committee_count = pre2.get_committee_count_at_slot(slot1).unwrap();
    let audited_committee_idx =
        compute_audited_committee_index(audit_seed2, slot1, committee_count).unwrap();
    let audited_committee = pre2
        .get_beacon_committee(slot1, audited_committee_idx)
        .unwrap()
        .committee;

    let att_data = AttestationData {
        slot: slot1,
        index: 0,
        beacon_block_root: root1,
        source: pre2.current_justified_checkpoint(),
        target: Checkpoint {
            epoch: E::genesis_epoch(),
            root: *pre2.get_block_root(Slot::new(0)).unwrap(),
        },
    };
    let att_domain = spec.get_domain(
        E::genesis_epoch(),
        Domain::BeaconAttester,
        &pre2.fork(),
        pre2.genesis_validators_root(),
    );
    let att_sr = att_data.signing_root(att_domain);

    let mut pool = crate::single_attestation_pool::SingleAttestationPoolPqDas::default();
    let mut has_pq = false;
    let mut has_bls = false;
    for &idx in audited_committee {
        let is_pq = pre2.get_validator(idx).unwrap().is_pq_validator(E::genesis_epoch());
        has_pq |= is_pq;
        has_bls |= !is_pq;
        let single = SingleAttestationPqDas {
            committee_index: audited_committee_idx,
            attester_index: idx as u64,
            data: att_data.clone(),
            signature: sign_consensus_for_validator(
                &pre2,
                idx,
                E::genesis_epoch(),
                att_sr,
                &bls_keys,
                &xmss_keys,
                5,
            ),
        };
        pool.insert::<E>(&single, att_sr, is_pq);
    }

    // Add a non-audited committee vote (when committee_count > 1) and verify it is excluded.
    if committee_count > 1 {
        let other_idx = (audited_committee_idx + 1) % committee_count;
        let other_member = pre2.get_beacon_committee(slot1, other_idx).unwrap().committee[0];
        let is_pq = pre2
            .get_validator(other_member)
            .unwrap()
            .is_pq_validator(E::genesis_epoch());
        pool.insert::<E>(
            &SingleAttestationPqDas {
                committee_index: other_idx,
                attester_index: other_member as u64,
                data: att_data,
                signature: sign_consensus_for_validator(
                    &pre2,
                    other_member,
                    E::genesis_epoch(),
                    att_sr,
                    &bls_keys,
                    &xmss_keys,
                    6,
                ),
            },
            att_sr,
            is_pq,
        );
    }

    let packed = compute_block_attestations_pq_das(
        &pre2,
        slot1,
        audit_seed2,
        &pool,
        1,
        &spec,
    )
    .unwrap();
    assert_eq!(packed.len(), 1);
    assert_eq!(packed[0].signature.len(), 1);
    if has_pq && has_bls {
        // Tight budget of 1 must select a PQ attester ahead of any BLS attester!
        assert!(packed[0].signature[0].is_xmss());
    }
    assert!(
        packed[0]
            .committee_bits
            .get(audited_committee_idx as usize)
            .unwrap()
    );
}

#[tokio::test]
async fn pq_das_slashings_and_voluntary_exits_gossip_and_block_inclusion() {
    let pq_indices = [0usize, 1usize];
    let (harness, bls_keys, xmss_keys) = pq_das_harness(32, &pq_indices);
    let spec = harness.spec.clone();
    let chain = &harness.chain;

    // Advance into shard_committee_period so voluntary exits are eligible.
    let target_slot = Slot::new(spec.shard_committee_period * E::slots_per_epoch() + 1);
    harness.set_current_slot(target_slot);
    let mut state = harness.get_current_state();
    complete_state_advance(&mut state, None, target_slot, None, &spec).unwrap();
    let epoch = state.current_epoch();

    // Verify dual-mode proposer slashing (PQ validator 0).
    let prop_domain = spec.get_domain(
        epoch,
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let mk_hdr = |leaf: xmss::LeafIndex, b: u8| {
        let message = BeaconBlockHeader {
            slot: target_slot,
            proposer_index: 0,
            parent_root: Hash256::ZERO,
            state_root: Hash256::ZERO,
            body_root: Hash256::repeat_byte(b),
        };
        let signature = sign_consensus_for_validator(
            &state,
            0,
            epoch,
            message.signing_root(prop_domain),
            &bls_keys,
            &xmss_keys,
            leaf,
        );
        SignedBeaconBlockHeaderPqDas { message, signature }
    };
    let prop_slashing = ProposerSlashingPqDas {
        signed_header_1: mk_hdr(0, 1),
        signed_header_2: mk_hdr(1, 2),
    };
    let ObservationOutcome::New(verified_prop) = chain
        .verify_proposer_slashing_pq_das_for_gossip(prop_slashing.clone())
        .unwrap()
    else {
        panic!("expected new proposer slashing");
    };
    chain.import_proposer_slashing_pq_das(verified_prop);
    assert_eq!(chain.op_pool.get_all_proposer_slashings_pq_das(), vec![prop_slashing]);

    // Verify dual-mode attester slashing (BLS validator 5).
    let att_domain = spec.get_domain(
        epoch,
        Domain::BeaconAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let mk_idx = |root_b: u8| {
        let data = AttestationData {
            slot: target_slot,
            beacon_block_root: Hash256::repeat_byte(root_b),
            ..Default::default()
        };
        let sig = sign_consensus_for_validator(
            &state,
            5,
            epoch,
            data.signing_root(att_domain),
            &bls_keys,
            &xmss_keys,
            0,
        );
        IndexedAttestationPqDas {
            attesting_indices: ProgressiveVariableList::new(vec![5]).unwrap(),
            data,
            signature: ProgressiveVariableList::new(vec![sig]).unwrap(),
        }
    };
    let att_slashing = AttesterSlashing::PqDas(AttesterSlashingPqDas {
        attestation_1: mk_idx(0xaa),
        attestation_2: mk_idx(0xbb),
    });
    let ObservationOutcome::New(verified_att) = chain
        .verify_attester_slashing_for_gossip(att_slashing)
        .unwrap()
    else {
        panic!("expected new attester slashing");
    };
    chain.import_attester_slashing(verified_att);

    // Verify dual-mode voluntary exits: PQ validator 1 (pq_das_fork_version) and BLS validator 6
    // (capella_fork_version, EIP-7044).
    let pq_exit_domain = spec.compute_domain(
        Domain::VoluntaryExit,
        spec.pq_das_fork_version,
        state.genesis_validators_root(),
    );
    let exit_pq = SignedVoluntaryExitPqDas {
        message: VoluntaryExit {
            epoch,
            validator_index: 1,
        },
        signature: ConsensusSignature::from_xmss(
            &xmss_sign(
                &xmss_keys[1],
                VoluntaryExit {
                    epoch,
                    validator_index: 1,
                }
                .signing_root(pq_exit_domain),
                0,
            )
            .unwrap(),
        ),
    };
    let ObservationOutcome::New(verified_exit_pq) = chain
        .verify_voluntary_exit_pq_das_for_gossip(exit_pq)
        .unwrap()
    else {
        panic!("expected new PQ voluntary exit");
    };
    chain.import_voluntary_exit_pq_das(verified_exit_pq);

    let capella_domain = spec.compute_domain(
        Domain::VoluntaryExit,
        spec.capella_fork_version,
        state.genesis_validators_root(),
    );
    let exit_bls = SignedVoluntaryExitPqDas {
        message: VoluntaryExit {
            epoch,
            validator_index: 6,
        },
        signature: ConsensusSignature::from_bls(
            &bls_keys[6].sk.sign(
                VoluntaryExit {
                    epoch,
                    validator_index: 6,
                }
                .signing_root(capella_domain),
            ),
        ),
    };
    let ObservationOutcome::New(verified_exit_bls) = chain
        .verify_voluntary_exit_pq_das_for_gossip(exit_bls)
        .unwrap()
    else {
        panic!("expected new BLS voluntary exit");
    };
    chain.import_voluntary_exit_pq_das(verified_exit_bls);
    assert_eq!(chain.op_pool.get_all_voluntary_exits_pq_das().len(), 2);

    // Produce a block at `target_slot` and confirm all operations are packed.
    let proposer = state.get_beacon_proposer_index(target_slot, &spec).unwrap();
    let parent_root = *state.get_block_root(target_slot - 1).unwrap();
    let randao = randao_for_proposer(&state, proposer, target_slot, &bls_keys, &spec);
    let (block, _, _, _, _, _) = chain
        .produce_block_on_state_gloas(
            state,
            None,
            parent_root,
            chain.canonical_head.cached_head().head_payload_status(),
            None,
            target_slot,
            randao,
            GraffitiSettings::new(None, None),
            ProduceBlockVerification::NoVerification,
            eth2::types::BuilderConfig::empty(),
        )
        .await
        .unwrap();
    assert_eq!(block.body().proposer_slashings_pq_das().unwrap().len(), 1);
    assert_eq!(block.body().attester_slashings_pq_das().unwrap().len(), 1);
    assert_eq!(block.body().voluntary_exits_pq_das().unwrap().len(), 2);
}

#[tokio::test]
async fn pq_das_external_builder_bid_gossip_verification() {
    let (harness, bls_keys, xmss_keys) = pq_das_harness(32, &[0, 1]);
    let spec = harness.spec.clone();
    let chain = &harness.chain;

    // Add two builders to the head state: builder 0 (legacy BLS) and builder 1 (PQ-active XMSS).
    let bls_builder_kp = bls::Keypair::random();
    let pq_builder_kp = bls::Keypair::random();
    let pq_builder_xmss = xmss::XmssSecretKey::from_seed_pruned(&[0x77; 32], 0..=15).unwrap();
    let head = chain.canonical_head.cached_head();
    let mut state = head.snapshot.beacon_state.clone();
    let genesis_hash = *state.latest_block_hash().unwrap();
    let parent_root = head.head_block_root();

    let builders = [
        BuilderPqDas::from(types::Builder {
            pubkey: bls_builder_kp.pk.compress(),
            version: 0,
            execution_address: Address::repeat_byte(0x10),
            balance: 100_000_000_000,
            deposit_epoch: E::genesis_epoch(),
            withdrawable_epoch: spec.far_future_epoch,
            pq_pubkey: Bytes40::ZERO,
            pq_activation_epoch: None,
        }),
        BuilderPqDas::from(types::Builder {
            pubkey: pq_builder_kp.pk.compress(),
            version: 0,
            execution_address: Address::repeat_byte(0x11),
            balance: 100_000_000_000,
            deposit_epoch: E::genesis_epoch(),
            withdrawable_epoch: spec.far_future_epoch,
            pq_pubkey: Bytes40::from(pq_builder_xmss.public_key().to_bytes()),
            pq_activation_epoch: Some(E::genesis_epoch()),
        }),
    ];
    if let BeaconState::PqDas(ref mut pq_state) = state {
        for builder in builders {
            pq_state.builders.push(builder).unwrap();
        }
    }

    // Seed proposer preferences for slot 2.
    let bid_slot = Slot::new(2);
    let proposer_index = state.get_beacon_proposer_index(bid_slot, &spec).unwrap();
    let prefs_domain = spec.get_domain(
        bid_slot.epoch(E::slots_per_epoch()),
        Domain::ProposerPreferences,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let prefs_msg = ProposerPreferences {
        proposal_slot: bid_slot,
        validator_index: proposer_index as u64,
        dependent_root: parent_root,
        fee_recipient: Address::repeat_byte(0x99),
        target_gas_limit: 30_000_000,
    };
    let prefs_sig = sign_consensus_for_validator(
        &state,
        proposer_index,
        bid_slot.epoch(E::slots_per_epoch()),
        prefs_msg.signing_root(prefs_domain),
        &bls_keys,
        &xmss_keys,
        0,
    );
    chain
        .verify_proposer_preferences_pq_das_for_gossip(Arc::new(SignedProposerPreferencesPqDas {
            message: prefs_msg.clone(),
            signature: prefs_sig,
        }))
        .unwrap();

    // Update canonical head snapshot's state for the builders check by testing through
    // verify_builder_signature_pq_das + bid gossip cache limits directly.
    let builder_domain = spec.get_domain(
        bid_slot.epoch(E::slots_per_epoch()),
        Domain::BeaconBuilder,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let make_bid = |builder_index: u64, value: u64| types::ExecutionPayloadBid::<E> {
        parent_block_hash: genesis_hash,
        parent_block_root: parent_root,
        block_hash: execution_layer::ExecutionBlockHash::from_root(Hash256::repeat_byte(
            builder_index as u8 + 1,
        )),
        prev_randao: *state.get_randao_mix(state.current_epoch()).unwrap(),
        fee_recipient: prefs_msg.fee_recipient,
        gas_limit: 30_000_000,
        builder_index,
        slot: bid_slot,
        value,
        execution_payment: 0,
        blob_kzg_commitments: Default::default(),
        execution_requests_root: ExecutionRequestsPqDas::<E>::default().tree_hash_root(),
    };

    let bls_bid_msg = make_bid(0, 100);
    let bls_bid = SignedExecutionPayloadBidPqDas {
        signature: ConsensusSignature::from_bls(
            &bls_builder_kp.sk.sign(bls_bid_msg.signing_root(builder_domain)),
        ),
        message: bls_bid_msg,
    };
    assert!(
        state_processing::per_block_processing::pq_das::verify_builder_signature_pq_das(
            &state,
            0,
            bid_slot.epoch(E::slots_per_epoch()),
            bls_bid.message.signing_root(builder_domain),
            &bls_bid.signature,
        )
        .unwrap()
    );

    let pq_bid_msg = make_bid(1, 200);
    let pq_bid = SignedExecutionPayloadBidPqDas {
        signature: ConsensusSignature::from_xmss(
            &xmss_sign(
                &pq_builder_xmss,
                pq_bid_msg.signing_root(builder_domain),
                0,
            )
            .unwrap(),
        ),
        message: pq_bid_msg,
    };
    assert!(
        state_processing::per_block_processing::pq_das::verify_builder_signature_pq_das(
            &state,
            1,
            bid_slot.epoch(E::slots_per_epoch()),
            pq_bid.message.signing_root(builder_domain),
            &pq_bid.signature,
        )
        .unwrap()
    );
    // Reject wrong scheme (BLS sig for PQ builder 1).
    assert!(
        !state_processing::per_block_processing::pq_das::verify_builder_signature_pq_das(
            &state,
            1,
            bid_slot.epoch(E::slots_per_epoch()),
            pq_bid.message.signing_root(builder_domain),
            &bls_bid.signature,
        )
        .unwrap()
    );
    // Reject lower-value bid in cache after higher-value bid.
    chain
        .gossip_verified_payload_bid_cache
        .observe_pq_das_for_testing(&pq_bid.message, 2)
        .unwrap();
    assert!(
        chain
            .gossip_verified_payload_bid_cache
            .observe_pq_das_for_testing(&bls_bid.message, 2)
            .is_err()
    );
}
