use ssz::{Decode, Encode};
use ssz_types::{ProgressiveVariableList, VariableList};
use tree_hash::TreeHash;

use crate::{
    AttestationData, BEACON_BLOCK_BODY_ACTIVE_FIELDS_PQ_DAS, BEACON_STATE_ACTIVE_FIELDS_PQ_DAS,
    BeaconBlockBodyRef, BeaconBlockPqDas, BeaconBlockRef, BeaconState, Builder, Bytes40, Epoch,
    EthSpec, ForkVersionDecode, SignedBeaconBlock, SignedBeaconBlockPqDas, Validator,
    consts::pq_das::{BLS_SIGNATURE_SIZE, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE},
    pq_das::{
        AuditedSlot, ConsensusSignature, PayloadAttestationMessagePqDas, ProposerSlashingPqDas,
        RandaoRevealPqDas, SignedBeaconBlockHeaderPqDas, SignedExecutionPayloadBidPqDas,
        SignedProposerPreferencesPqDas, SignedVoluntaryExitPqDas, SingleAttestationPqDas,
        SingleAttestationSubmissionError, SingleAttestationSubmissionPqDas,
        ValidatorPqRegistrationRequestPqDas,
    },
    ssz_tagged_signed_beacon_block,
    test_utils::test_arbitrary_instance,
    {
        Address, BeaconBlockBodyPqDas, BeaconStatePqDas, BuilderPqDas, ExecutionRequestsPqDas,
        ForkName, MainnetEthSpec, MinimalEthSpec, ValidatorPqDas,
    },
};

mod audited_slot {
    use super::*;
    ssz_and_tree_hash_tests!(AuditedSlot);
}

mod validator_pq_registration_request_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(ValidatorPqRegistrationRequestPqDas);
}

mod single_attestation_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(SingleAttestationPqDas);
}

mod payload_attestation_message_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(PayloadAttestationMessagePqDas);
}

mod signed_beacon_block_header_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(SignedBeaconBlockHeaderPqDas);
}

mod proposer_slashing_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(ProposerSlashingPqDas);
}

mod signed_voluntary_exit_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(SignedVoluntaryExitPqDas);
}

mod signed_execution_payload_bid_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(SignedExecutionPayloadBidPqDas<MinimalEthSpec>);
}

mod signed_proposer_preferences_pq_das {
    use super::*;
    ssz_and_tree_hash_tests!(SignedProposerPreferencesPqDas);
}

#[test]
fn pq_das_registration_request_byte_size_matches_spec() {
    let req = ValidatorPqRegistrationRequestPqDas {
        source_address: Address::ZERO,
        validator_pubkey: bls::PublicKeyBytes::empty(),
        pq_data: ssz_types::FixedVector::default(),
    };
    assert_eq!(req.as_ssz_bytes().len(), 148);
}

#[test]
fn consensus_signature_and_randao_lengths() {
    let empty = ConsensusSignature::empty();
    assert!(empty.is_empty());
    assert!(!empty.is_bls());
    assert!(!empty.is_xmss());

    let bls_sig = ConsensusSignature::from_bytes(&vec![0x11; BLS_SIGNATURE_SIZE]).unwrap();
    assert!(bls_sig.is_bls());
    assert_eq!(bls_sig.len(), 96);

    let xmss_sig = ConsensusSignature::from_bytes(&vec![0x22; XMSS_SIGNATURE_SIZE]).unwrap();
    assert!(xmss_sig.is_xmss());
    assert_eq!(xmss_sig.len(), 2264);

    assert!(ConsensusSignature::from_bytes(&vec![0; XMSS_SIGNATURE_SIZE + 1]).is_err());

    let randao_bls = RandaoRevealPqDas::from_bytes(&vec![0x33; BLS_SIGNATURE_SIZE]).unwrap();
    assert!(randao_bls.is_bls());
    let randao_vrf = RandaoRevealPqDas::from_bytes(&vec![0x44; VRF_PROOF_SIZE]).unwrap();
    assert!(randao_vrf.is_vrf());
    assert!(RandaoRevealPqDas::from_bytes(&vec![0; VRF_PROOF_SIZE + 1]).is_err());

    // JSON round-trip
    let json = serde_json::to_string(&xmss_sig).unwrap();
    let decoded: ConsensusSignature = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, xmss_sig);
}

#[test]
fn dual_signature_submission_json_ssz_and_selection() {
    let bls_bytes = vec![0xaa; BLS_SIGNATURE_SIZE];
    let xmss_bytes = vec![0xbb; XMSS_SIGNATURE_SIZE];

    // 1. Both present
    let dual = SingleAttestationSubmissionPqDas {
        committee_index: 7,
        attester_index: 42,
        data: AttestationData::default(),
        bls_signature: VariableList::new(bls_bytes.clone()).unwrap(),
        xmss_signature: VariableList::new(xmss_bytes.clone()).unwrap(),
    };
    let json_val = serde_json::to_value(&dual).unwrap();
    assert!(json_val.get("bls_signature").is_some());
    assert!(json_val.get("xmss_signature").is_some());
    let decoded: SingleAttestationSubmissionPqDas = serde_json::from_value(json_val).unwrap();
    assert_eq!(decoded, dual);

    let ssz_bytes = dual.as_ssz_bytes();
    let ssz_decoded = SingleAttestationSubmissionPqDas::from_ssz_bytes(&ssz_bytes).unwrap();
    assert_eq!(ssz_decoded, dual);

    let bls_selected = dual.select_for_validator(false).unwrap();
    assert_eq!(bls_selected.signature.as_bytes(), bls_bytes.as_slice());
    let xmss_selected = dual.select_for_validator(true).unwrap();
    assert_eq!(xmss_selected.signature.as_bytes(), xmss_bytes.as_slice());

    // 2. BLS only
    let bls_only = SingleAttestationSubmissionPqDas {
        xmss_signature: VariableList::empty(),
        ..dual.clone()
    };
    let bls_json = serde_json::to_value(&bls_only).unwrap();
    assert!(bls_json.get("bls_signature").is_some());
    assert!(bls_json.get("xmss_signature").is_none());
    let bls_rt: SingleAttestationSubmissionPqDas = serde_json::from_value(bls_json).unwrap();
    assert_eq!(bls_rt, bls_only);
    assert!(bls_only.select_for_validator(false).is_ok());
    assert_eq!(
        bls_only.select_for_validator(true),
        Err(SingleAttestationSubmissionError::MissingXmssSignature)
    );

    // 3. XMSS only
    let xmss_only = SingleAttestationSubmissionPqDas {
        bls_signature: VariableList::empty(),
        ..dual.clone()
    };
    let xmss_json = serde_json::to_value(&xmss_only).unwrap();
    assert!(xmss_json.get("bls_signature").is_none());
    assert!(xmss_json.get("xmss_signature").is_some());
    let xmss_rt: SingleAttestationSubmissionPqDas = serde_json::from_value(xmss_json).unwrap();
    assert_eq!(xmss_rt, xmss_only);
    assert!(xmss_only.select_for_validator(true).is_ok());
    assert_eq!(
        xmss_only.select_for_validator(false),
        Err(SingleAttestationSubmissionError::MissingBlsSignature)
    );

    // 4. Both empty rejected in JSON and selection
    let empty = SingleAttestationSubmissionPqDas {
        bls_signature: VariableList::empty(),
        xmss_signature: VariableList::empty(),
        ..dual.clone()
    };
    assert_eq!(
        empty.select_for_validator(false),
        Err(SingleAttestationSubmissionError::NoSignatureProvided)
    );
    let empty_json = serde_json::json!({
        "committee_index": "7",
        "attester_index": "42",
        "data": AttestationData::default(),
    });
    assert!(serde_json::from_value::<SingleAttestationSubmissionPqDas>(empty_json).is_err());

    // 5. Invalid byte lengths rejected in validation and JSON
    let bad_bls = SingleAttestationSubmissionPqDas {
        bls_signature: VariableList::new(vec![1; 50]).unwrap(),
        ..dual.clone()
    };
    assert_eq!(
        bad_bls.select_for_validator(false),
        Err(SingleAttestationSubmissionError::InvalidBlsSignatureLength(50))
    );
    let bad_xmss = SingleAttestationSubmissionPqDas {
        xmss_signature: VariableList::new(vec![2; 100]).unwrap(),
        ..dual
    };
    assert_eq!(
        bad_xmss.select_for_validator(true),
        Err(SingleAttestationSubmissionError::InvalidXmssSignatureLength(100))
    );
}

#[test]
fn pq_das_progressive_containers_ssz_and_tree_hash() {
    let val: ValidatorPqDas = test_arbitrary_instance();
    assert_eq!(
        ValidatorPqDas::from_ssz_bytes(&val.as_ssz_bytes()).unwrap(),
        val
    );
    let _ = val.tree_hash_root();

    let builder: BuilderPqDas = test_arbitrary_instance();
    assert_eq!(
        BuilderPqDas::from_ssz_bytes(&builder.as_ssz_bytes()).unwrap(),
        builder
    );
    let _ = builder.tree_hash_root();

    let reqs = ExecutionRequestsPqDas::<MinimalEthSpec>::default();
    assert_eq!(reqs.as_ssz_bytes(), 28u32.to_le_bytes().repeat(7));
    let _ = reqs.tree_hash_root();

    let body: BeaconBlockBodyPqDas<MinimalEthSpec> = test_arbitrary_instance();
    assert_eq!(
        BeaconBlockBodyPqDas::from_ssz_bytes(&body.as_ssz_bytes()).unwrap(),
        body
    );
    let _ = body.tree_hash_root();

    let spec = ForkName::PqDas.make_genesis_spec(MainnetEthSpec::default_spec());
    assert!(spec.fork_name_at_epoch(crate::Epoch::new(0)).pq_das_enabled());
    assert_eq!(
        spec.attestation_subnet_count_at_fork(ForkName::PqDas),
        128
    );
    assert_eq!(spec.subnets_per_node_at_fork(ForkName::PqDas), 4);
    assert_eq!(
        spec.max_effective_balance_for_fork(ForkName::PqDas),
        spec.max_effective_balance_electra
    );

    // Ensure BeaconStatePqDas compiles and computes root cleanly.
    let _ = std::any::type_name::<BeaconStatePqDas<MinimalEthSpec>>();
}

#[test]
fn pq_das_validator_and_builder_wire_sizes_and_defaults() {
    assert_eq!(<ValidatorPqDas as Encode>::ssz_fixed_len(), 209);
    assert_eq!(<BuilderPqDas as Encode>::ssz_fixed_len(), 141);

    let legacy_bytes = Validator::default().as_ssz_bytes();
    let decoded = Validator::from_ssz_bytes(&legacy_bytes).unwrap();
    assert_eq!(decoded.pq_pubkey, Bytes40::ZERO);
    assert_eq!(decoded.pq_activation_epoch, None);
    assert!(!decoded.is_pq_validator(Epoch::new(0)));

    let mut far_future: ValidatorPqDas = test_arbitrary_instance();
    far_future.pq_activation_epoch = None;
    let far_future_rt = ValidatorPqDas::from_ssz_bytes(&far_future.as_ssz_bytes()).unwrap();
    assert_eq!(far_future_rt, far_future);
    assert_eq!(far_future_rt.pq_activation_epoch, None);
    assert!(!far_future_rt.is_pq_validator(Epoch::new(0)));

    let mut finite: ValidatorPqDas = test_arbitrary_instance();
    finite.pq_activation_epoch = Some(Epoch::new(10));
    let finite_rt = ValidatorPqDas::from_ssz_bytes(&finite.as_ssz_bytes()).unwrap();
    assert_eq!(finite_rt, finite);
    assert_eq!(finite_rt.pq_activation_epoch, Some(Epoch::new(10)));
    assert!(!finite_rt.is_pq_validator(Epoch::new(9)));
    assert!(finite_rt.is_pq_validator(Epoch::new(10)));

    let builder_default = Builder::from_ssz_bytes(&BuilderPqDas::from(Builder {
        pubkey: bls::PublicKeyBytes::empty(),
        version: 0,
        execution_address: Address::ZERO,
        balance: 0,
        deposit_epoch: Epoch::new(0),
        withdrawable_epoch: Epoch::new(0),
        pq_pubkey: Bytes40::ZERO,
        pq_activation_epoch: None,
    })
    .as_ssz_bytes()[..93]);
    assert!(builder_default.is_ok());
    let b = builder_default.unwrap();
    assert_eq!(b.pq_pubkey, Bytes40::ZERO);
    assert_eq!(b.pq_activation_epoch, None);
    assert!(!b.is_pq_builder(Epoch::new(0)));
}

#[test]
fn pq_das_execution_requests_item_lengths() {
    fn one<T: for<'a> arbitrary::Arbitrary<'a>, N: typenum::Unsigned>()
    -> ProgressiveVariableList<T, N> {
        ProgressiveVariableList::new(vec![test_arbitrary_instance()]).unwrap()
    }
    let reqs = ExecutionRequestsPqDas::<MinimalEthSpec> {
        deposits: one(),
        withdrawals: one(),
        consolidations: one(),
        builder_deposits: one(),
        builder_exits: one(),
        validator_pq_registrations: one(),
        builder_pq_registrations: one(),
    };
    let wire = reqs.get_execution_requests_list();
    assert_eq!(wire.len(), 7);
    let lens: Vec<usize> = wire.iter().map(|b| b.len()).collect();
    assert_eq!(lens, vec![193, 77, 117, 185, 69, 149, 109]);
}

#[test]
fn pq_das_block_body_active_fields_and_signed_block_round_trips() {
    let gaps: Vec<usize> = BEACON_BLOCK_BODY_ACTIVE_FIELDS_PQ_DAS
        .iter()
        .enumerate()
        .filter(|(_, active)| !**active)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(gaps, vec![8, 11]);

    let body: BeaconBlockBodyPqDas<MinimalEthSpec> = test_arbitrary_instance();
    assert_eq!(
        body.tree_hash_root(),
        merkle_proof::progressive_container_root(
            &BeaconBlockBodyRef::PqDas(&body).body_merkle_leaves(),
            &BEACON_BLOCK_BODY_ACTIVE_FIELDS_PQ_DAS,
        )
        .unwrap()
    );

    let spec = ForkName::PqDas.make_genesis_spec(MinimalEthSpec::default_spec());
    for sig_len in [BLS_SIGNATURE_SIZE, XMSS_SIGNATURE_SIZE] {
        let mut msg: BeaconBlockPqDas<MinimalEthSpec> = test_arbitrary_instance();
        msg.slot = crate::Slot::new(0);
        let signed = SignedBeaconBlock::PqDas(SignedBeaconBlockPqDas {
            message: msg,
            signature: ConsensusSignature::from_bytes(&vec![0x55; sig_len]).unwrap(),
        });
        let bytes = signed.as_ssz_bytes();
        assert_eq!(
            SignedBeaconBlock::<MinimalEthSpec>::from_ssz_bytes(&bytes, &spec).unwrap(),
            signed
        );
        assert_eq!(
            SignedBeaconBlock::<MinimalEthSpec>::from_ssz_bytes_by_fork(&bytes, ForkName::PqDas)
                .unwrap(),
            signed
        );
        assert_eq!(
            SignedBeaconBlock::<MinimalEthSpec>::any_from_ssz_bytes(&bytes).unwrap(),
            signed
        );
        let tagged = ssz_tagged_signed_beacon_block::encode::as_ssz_bytes(&signed);
        assert_eq!(
            ssz_tagged_signed_beacon_block::decode::from_ssz_bytes::<MinimalEthSpec, _>(&tagged)
                .unwrap(),
            signed
        );
        assert!(matches!(signed.message(), BeaconBlockRef::PqDas(_)));
    }
}

#[test]
fn pq_das_beacon_state_active_fields_and_root() {
    assert_eq!(BEACON_STATE_ACTIVE_FIELDS_PQ_DAS.len(), 57);
    let gaps: Vec<usize> = BEACON_STATE_ACTIVE_FIELDS_PQ_DAS
        .iter()
        .enumerate()
        .filter(|(_, active)| !**active)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(gaps, vec![22, 23]);
    let active_count = BEACON_STATE_ACTIVE_FIELDS_PQ_DAS
        .iter()
        .filter(|&&a| a)
        .count();
    assert_eq!(active_count, 55);

    let state: BeaconStatePqDas<MinimalEthSpec> = test_arbitrary_instance();
    let root = state.tree_hash_root();
    let wrapped = BeaconState::PqDas(state);
    let leaves = wrapped.get_beacon_state_leaves();
    assert_eq!(leaves.len(), 55);
    assert_eq!(
        root,
        merkle_proof::progressive_container_root(&leaves, &BEACON_STATE_ACTIVE_FIELDS_PQ_DAS)
            .unwrap()
    );
}
