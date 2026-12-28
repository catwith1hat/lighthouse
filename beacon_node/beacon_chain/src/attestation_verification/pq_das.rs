//! Gossip verification of unaggregated `pq_das` attestations (`SingleAttestationPqDas`).
//!
//! Enforces `pq_das` networking rules (`specs/_features/pq_das/p2p-interface.md`):
//! - Deduplication keyed on `(att_epoch, attester_index)` (NOT `target.epoch`).
//! - Multi-epoch FFG round target epoch check against `current_round_start_epoch` /
//!   `previous_round_start_epoch`.
//! - Static `PQ_DAS_SUBNET_COUNT = 128` subnet check.
//! - Dual-mode BLS / leanXMSS signature verification dispatched by
//!   `is_pq_validator(state.validators[attester_index], att_epoch)`.

use super::{Error, VerifiedAttestation, verify_head_block_is_known, verify_propagation_slot_range};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes, metrics};
use proto_array::ExecutionStatus;
use ssz::ProgressiveBitList;
use ssz_types::BitVector;
use state_processing::{
    GloasVerificationContext, per_block_processing::pq_das::verify_validator_signature_pq_das,
    per_slot_processing,
};
use types::{
    Attestation, AttestationPqDas, AttestationRef, BeaconState, ConsensusSignatures, Domain,
    EthSpec, Hash256, IndexedAttestation, SignedRoot, SingleAttestationPqDas, SubnetId,
};

/// A `SingleAttestationPqDas` verified for gossip propagation, fork choice, and block inclusion.
#[derive(Clone)]
pub struct VerifiedSingleAttestationPqDas<T: BeaconChainTypes> {
    single_attestation: SingleAttestationPqDas,
    attestation: Attestation<T::EthSpec>,
    indexed_attestation: IndexedAttestation<T::EthSpec>,
    subnet_id: SubnetId,
    signing_root: Hash256,
    is_pq: bool,
}

impl<T: BeaconChainTypes> VerifiedSingleAttestationPqDas<T> {
    /// Verify `attestation` against `pq_das` gossip rules.
    pub fn verify(
        attestation: &SingleAttestationPqDas,
        subnet_id: Option<SubnetId>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, Error> {
        let data = &attestation.data;
        let attester_index = attestation.attester_index;
        let committee_index = attestation.committee_index;
        let slots_per_epoch = T::EthSpec::slots_per_epoch();
        let att_epoch = data.slot.epoch(slots_per_epoch);

        // [IGNORE] Deduplicate by `(att_epoch, attester_index)` so multi-epoch FFG rounds
        // propagate fresh votes every epoch.
        if chain
            .observed_gossip_attesters
            .read()
            .validator_has_been_observed(att_epoch, attester_index as usize)
            .unwrap_or(false)
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: attester_index,
                epoch: att_epoch,
            });
        }

        // [REJECT] `data.index` must be 0 or 1 (payload timeliness bit).
        if data.index >= 2 {
            return Err(Error::CommitteeIndexInvalid);
        }

        // [IGNORE] Propagation slot range with clock disparity tolerance.
        verify_propagation_slot_range::<_, T::EthSpec>(&chain.slot_clock, data, &chain.spec)?;

        // [IGNORE] The attestation epoch is at or after `PQ_DAS_FORK_EPOCH`.
        if let Some(pq_das_fork_epoch) = chain.spec.pq_das_fork_epoch
            && att_epoch < pq_das_fork_epoch
        {
            return Err(Error::PastSlot {
                attestation_slot: data.slot,
                earliest_permissible_slot: pq_das_fork_epoch.start_slot(slots_per_epoch),
            });
        }
        if !chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(data.slot)
            .pq_das_enabled()
        {
            return Err(Error::InvalidSignature);
        }

        // [IGNORE/REJECT] Head block must be known and descend from finalized checkpoint.
        let head_block =
            verify_head_block_is_known(chain, data, chain.config.import_max_skip_slots)?;

        // [REJECT] Same-slot attestation must have `index == 0`.
        if head_block.slot == data.slot && data.index != 0 {
            return Err(Error::CommitteeIndexNonZero(data.index as usize));
        }

        // [IGNORE/REJECT] Payload presence/validity for `index == 1`.
        if data.index == 1 {
            let beacon_block_root = data.beacon_block_root;
            if !head_block.payload_received {
                return Err(Error::UnknownPayloadEnvelope { beacon_block_root });
            }
            match head_block.execution_status {
                ExecutionStatus::Optimistic(_) => {
                    return Err(Error::OptimisticPayload { beacon_block_root });
                }
                ExecutionStatus::Invalid(_) => {
                    return Err(Error::InvalidPayload { beacon_block_root });
                }
                _ => {}
            }
        }

        // Head state checks.
        let head = chain.canonical_head.cached_head();
        let head_state = &head.snapshot.beacon_state;
        if attester_index as usize >= head_state.validators().len() {
            return Err(Error::ValidatorIndexTooHigh(attester_index as usize));
        }
        if att_epoch.saturating_add(1u64) < head_state.current_epoch() {
            return Err(Error::PastSlot {
                attestation_slot: data.slot,
                earliest_permissible_slot: head_state
                    .previous_epoch()
                    .start_slot(slots_per_epoch),
            });
        }

        // Advance a temporary copy when attesting into a future epoch relative to the head state.
        let mut advanced_state: Option<BeaconState<T::EthSpec>> = None;
        let state_for_round: &BeaconState<T::EthSpec> = if head_state.current_epoch() < att_epoch {
            let mut copy = head_state.clone();
            let target_slot = att_epoch.start_slot(slots_per_epoch);
            while copy.slot() < target_slot {
                let gloas_ctx = chain
                    .builder_onboarding_cache
                    .as_deref()
                    .map_or(GloasVerificationContext::FullVerification, |cache| {
                        GloasVerificationContext::CachedVerification(cache)
                    });
                per_slot_processing(&mut copy, None, gloas_ctx, &chain.spec)
                    .map_err(|e| Error::BeaconChainError(Box::new(BeaconChainError::from(e))))?;
            }
            advanced_state = Some(copy);
            advanced_state.as_ref().expect("just assigned")
        } else {
            head_state
        };

        let BeaconState::PqDas(pq_state) = state_for_round else {
            return Err(Error::InvalidSignature);
        };

        // Multi-epoch FFG round target epoch check.
        let expected_target_epoch = if att_epoch >= pq_state.current_round_start_epoch {
            pq_state.current_round_start_epoch
        } else {
            pq_state.previous_round_start_epoch
        };
        if data.target.epoch != expected_target_epoch {
            return Err(Error::InvalidTargetEpoch {
                slot: data.slot,
                epoch: data.target.epoch,
            });
        }

        // Multi-epoch round-safe target root check.
        let target_slot = data.target.epoch.start_slot(slots_per_epoch);
        let expected_target_root = if head_block.slot <= target_slot {
            Some(data.beacon_block_root)
        } else {
            let ancestor = chain
                .canonical_head
                .fork_choice_read_lock()
                .proto_array()
                .iter_block_roots(&data.beacon_block_root)
                .find(|(_, slot)| *slot <= target_slot)
                .map(|(root, _)| root);
            ancestor.or_else(|| {
                if data.target.epoch == pq_state.current_round_start_epoch
                    && pq_state.current_round_target_root != Hash256::ZERO
                {
                    Some(pq_state.current_round_target_root)
                } else if data.target.epoch == pq_state.previous_round_start_epoch
                    && pq_state.previous_round_target_root != Hash256::ZERO
                {
                    Some(pq_state.previous_round_target_root)
                } else {
                    state_for_round.get_block_root(target_slot).ok().copied()
                }
            })
        };
        if expected_target_root != Some(data.target.root) {
            return Err(Error::InvalidTargetRoot {
                attestation: data.target.root,
                expected: expected_target_root,
            });
        }

        // Committee membership & static 128-subnet check.
        let (committee_opt, committees_per_slot) = if advanced_state.is_some() {
            let committee = state_for_round
                .get_beacon_committee(data.slot, committee_index)
                .ok()
                .map(|bc| bc.committee.to_vec());
            let count = state_for_round
                .get_committee_count_at_slot(data.slot)
                .map_err(BeaconChainError::from)?;
            (committee, count)
        } else {
            chain.with_committee_cache(head.head_block_root(), att_epoch, |cached, _| {
                let cache = cached.committee_cache.as_ref();
                let committee = cache
                    .get_beacon_committee(data.slot, committee_index)
                    .map(|bc| bc.committee.to_vec());
                Ok((committee, cache.committees_per_slot()))
            })?
        };
        let Some(committee) = committee_opt else {
            return Err(Error::NoCommitteeForSlotAndIndex {
                slot: data.slot,
                index: committee_index,
            });
        };
        let Some(committee_position) = committee
            .iter()
            .position(|&idx| idx == attester_index as usize)
        else {
            return Err(Error::AttesterNotInCommittee {
                attester_index,
                committee_index,
                slot: data.slot,
            });
        };

        let expected_subnet_id = SubnetId::compute_subnet::<T::EthSpec>(
            data.slot,
            committee_index,
            committees_per_slot,
            &chain.spec,
        )
        .map_err(BeaconChainError::from)?;
        if let Some(subnet_id) = subnet_id
            && subnet_id != expected_subnet_id
        {
            return Err(Error::InvalidSubnetId {
                received: subnet_id,
                expected: expected_subnet_id,
            });
        }

        // Dual-mode BLS / leanXMSS signature verification under `att_epoch` domain.
        let domain = chain.spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &chain.spec.fork_at_epoch(att_epoch),
            chain.genesis_validators_root,
        );
        let signing_root = data.signing_root(domain);
        let is_pq = state_for_round
            .validators()
            .get(attester_index as usize)
            .ok_or(Error::ValidatorIndexTooHigh(attester_index as usize))?
            .is_pq_validator(att_epoch);
        {
            let _signature_verification_timer =
                metrics::start_timer(&metrics::ATTESTATION_PROCESSING_SIGNATURE_TIMES);
            let valid = verify_validator_signature_pq_das(
                state_for_round,
                attester_index as usize,
                att_epoch,
                signing_root,
                &attestation.signature,
            )
            .map_err(BeaconChainError::from)?;
            if !valid {
                return Err(Error::InvalidSignature);
            }
        }

        // Record `(att_epoch, attester_index)` atomically after signature verification.
        if chain
            .observed_gossip_attesters
            .write()
            .observe_validator(att_epoch, attester_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorAttestationKnown {
                validator_index: attester_index,
                epoch: att_epoch,
            });
        }

        let mut committee_bits: BitVector<<T::EthSpec as EthSpec>::MaxCommitteesPerSlotPqDas> =
            BitVector::default();
        committee_bits
            .set(committee_index as usize, true)
            .map_err(|e| Error::Invalid(e.into()))?;
        let mut aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
        aggregation_bits
            .set(committee_position, true)
            .map_err(|e| Error::Invalid(e.into()))?;

        Ok(Self {
            attestation: Attestation::PqDas(AttestationPqDas {
                aggregation_bits,
                data: data.clone(),
                signature: ConsensusSignatures::<T::EthSpec>::new(vec![
                    attestation.signature.clone(),
                ])?,
                committee_bits,
            }),
            indexed_attestation: attestation.to_indexed()?,
            single_attestation: attestation.clone(),
            subnet_id: expected_subnet_id,
            signing_root,
            is_pq,
        })
    }

    pub fn single_attestation(&self) -> &SingleAttestationPqDas {
        &self.single_attestation
    }

    pub fn subnet_id(&self) -> SubnetId {
        self.subnet_id
    }

    pub fn signing_root(&self) -> Hash256 {
        self.signing_root
    }

    pub fn is_pq(&self) -> bool {
        self.is_pq
    }

    pub fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }
}

impl<T: BeaconChainTypes> VerifiedAttestation<T> for VerifiedSingleAttestationPqDas<T> {
    fn attestation(&self) -> AttestationRef<'_, T::EthSpec> {
        self.attestation.to_ref()
    }

    fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::ServerSentEventHandler;
    use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME};
    use bls::Keypair;
    use eth2::types::EventKind;
    use types::{
        AttestationData, Bytes40, ConsensusSignature, Epoch, ForkName, MinimalEthSpec, SignedRoot,
        SingleAttestationSubmissionPqDas, Slot, SubnetId,
        test_utils::generate_deterministic_keypairs, xmss_sign,
    };
    use xmss::XmssSecretKey;

    type E = MinimalEthSpec;
    type H = BeaconChainHarness<EphemeralHarnessType<E>>;

    fn setup_pq_das_harness(
        pq_validator_indices: &[usize],
        pq_activation_epoch: u64,
    ) -> (H, Vec<Keypair>, Vec<(usize, XmssSecretKey)>) {
        let spec = ForkName::PqDas.make_genesis_spec(E::default_spec());
        let num_validators = 64usize;
        let keypairs = generate_deterministic_keypairs(num_validators);
        let mut state = genesis::InteropGenesisBuilder::<E>::default()
            .set_alternating_eth1_withdrawal_credentials()
            .build_genesis_state(
                &keypairs,
                HARNESS_GENESIS_TIME,
                Hash256::repeat_byte(0x55),
                &spec,
            )
            .unwrap();

        let mut xmss_keys = Vec::new();
        for &idx in pq_validator_indices {
            let sk = XmssSecretKey::from_seed_pruned(&[(idx as u8).wrapping_add(1); 32], 0..=31)
                .unwrap();
            let v = state.get_validator_mut(idx).unwrap();
            v.pq_pubkey = Bytes40::from(sk.public_key().to_bytes());
            v.pq_activation_epoch = Some(Epoch::new(pq_activation_epoch));
            xmss_keys.push((idx, sk));
        }

        state.build_caches(&spec).unwrap();
        let harness = H::builder(E::default())
            .spec(spec.into())
            .keypairs(keypairs.clone())
            .initial_mutator(Box::new(|b| {
                b.event_handler(Some(ServerSentEventHandler::new_with_capacity(64)))
            }))
            .genesis_state_ephemeral_store(state)
            .mock_execution_layer()
            .build();
        (harness, keypairs, xmss_keys)
    }

    fn sign_att_bls(
        chain: &BeaconChain<EphemeralHarnessType<E>>,
        data: &AttestationData,
        kp: &Keypair,
    ) -> ConsensusSignature {
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        let domain = chain.spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &chain.spec.fork_at_epoch(att_epoch),
            chain.genesis_validators_root,
        );
        ConsensusSignature::from_bls(&kp.sk.sign(data.signing_root(domain)))
    }

    fn sign_att_xmss(
        chain: &BeaconChain<EphemeralHarnessType<E>>,
        data: &AttestationData,
        sk: &XmssSecretKey,
        leaf: u32,
    ) -> ConsensusSignature {
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        let domain = chain.spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &chain.spec.fork_at_epoch(att_epoch),
            chain.genesis_validators_root,
        );
        ConsensusSignature::from_xmss(&xmss_sign(sk, data.signing_root(domain), leaf).unwrap())
    }

    fn find_validator_duty_in_epoch(
        chain: &BeaconChain<EphemeralHarnessType<E>>,
        epoch: Epoch,
        target: usize,
    ) -> (Slot, u64, SubnetId) {
        let spe = E::slots_per_epoch();
        let head = chain.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        let mut copy = state.clone();
        let start_slot = epoch.start_slot(spe);
        while copy.slot() < start_slot {
            per_slot_processing(
                &mut copy,
                None,
                GloasVerificationContext::FullVerification,
                &chain.spec,
            )
            .unwrap();
        }
        let count = copy.get_committee_count_at_slot(start_slot).unwrap();
        for offset in 0..spe {
            let slot = start_slot + offset;
            for ci in 0..count {
                let bc = copy.get_beacon_committee(slot, ci).unwrap();
                if bc.committee.contains(&target) {
                    let subnet =
                        SubnetId::compute_subnet::<E>(slot, ci, count, &chain.spec).unwrap();
                    return (slot, ci, subnet);
                }
            }
        }
        panic!("validator {target} not found in any committee in epoch {epoch}");
    }

    #[tokio::test]
    async fn select_and_verify_dual_mode_and_multi_epoch_round() {
        // Make validator 0 PQ-active from epoch 0 and validator 1 legacy BLS.
        let (harness, keypairs, xmss_keys) = setup_pq_das_harness(&[0], 0);
        let chain = &harness.chain;
        let pq_sk = &xmss_keys[0].1;
        let mut sse_rx = chain
            .event_handler
            .as_ref()
            .unwrap()
            .subscribe_single_attestation();

        // Advance to epoch 1 (slot 8) while round 1 started at epoch 0 so target.epoch < att_epoch.
        let spe = E::slots_per_epoch();
        for _ in 0..spe {
            harness.advance_slot();
        }
        let (slot_ep1, pq_ci, pq_subnet) = find_validator_duty_in_epoch(chain, Epoch::new(1), 0);
        while chain.slot().unwrap() < slot_ep1 {
            harness.advance_slot();
        }
        let head = chain.canonical_head.cached_head();
        let (bls_ci, bls_idx) = {
            let state = &head.snapshot.beacon_state;
            let mut copy = state.clone();
            while copy.slot() < slot_ep1 {
                per_slot_processing(
                    &mut copy,
                    None,
                    GloasVerificationContext::FullVerification,
                    &chain.spec,
                )
                .unwrap();
            }
            let count = copy.get_committee_count_at_slot(slot_ep1).unwrap();
            let mut found = None;
            for ci in 0..count {
                let bc = copy.get_beacon_committee(slot_ep1, ci).unwrap();
                if let Some(&idx) = bc.committee.iter().find(|&&i| i != 0) {
                    found = Some((ci, idx));
                    break;
                }
            }
            found.unwrap()
        };

        // produce_unaggregated_attestation returns round start epoch 0, NOT att_epoch 1.
        let produced = chain.produce_unaggregated_attestation(slot_ep1, pq_ci).unwrap();
        let data = produced.data().clone();
        assert_eq!(data.target.epoch, Epoch::new(0));
        assert_eq!(data.slot.epoch(spe), Epoch::new(1));

        // Ensure head state tracks slot_ep1 so produce matches current round root.
        let pq_xmss_sig = sign_att_xmss(chain, &data, pq_sk, 1);
        let garbage_bls = vec![0xde; 96];
        let pq_sub = SingleAttestationSubmissionPqDas::new(
            pq_ci,
            0,
            data.clone(),
            Some(&garbage_bls),
            Some(pq_xmss_sig.as_bytes()),
        )
        .unwrap();

        // CL selects XMSS and ignores garbage BLS for PQ-active validator 0.
        let selected_pq = chain.select_single_attestation_pq_das(&pq_sub).unwrap();
        assert!(selected_pq.signature.is_xmss());
        assert_eq!(selected_pq.signature, pq_xmss_sig);

        // BLS-only for PQ-active fails with MissingXmssSignature.
        let bls_only_for_pq = SingleAttestationSubmissionPqDas::new(
            pq_ci,
            0,
            data.clone(),
            Some(&garbage_bls),
            None,
        )
        .unwrap();
        assert!(matches!(
            chain.select_single_attestation_pq_das(&bls_only_for_pq),
            Err(Error::Submission(
                types::SingleAttestationSubmissionError::MissingXmssSignature
            ))
        ));

        // Out-of-range validator index fails with ValidatorIndexTooHigh.
        let oob = SingleAttestationSubmissionPqDas::new(
            pq_ci,
            9999,
            data.clone(),
            Some(&garbage_bls),
            None,
        )
        .unwrap();
        assert!(matches!(
            chain.select_single_attestation_pq_das(&oob),
            Err(Error::ValidatorIndexTooHigh(9999))
        ));

        // Wrong subnet fails with InvalidSubnetId.
        let wrong_subnet = SubnetId::new((*pq_subnet + 1) % 128);
        assert!(matches!(
            chain.verify_single_attestation_pq_das_for_gossip(&selected_pq, Some(wrong_subnet)),
            Err(Error::InvalidSubnetId { .. })
        ));

        // Wrong scheme (BLS signature submitted directly for PQ validator) fails verification.
        let wrong_scheme_pq = SingleAttestationPqDas {
            committee_index: pq_ci,
            attester_index: 0,
            data: data.clone(),
            signature: sign_att_bls(chain, &data, &keypairs[0]),
        };
        assert!(matches!(
            chain.verify_single_attestation_pq_das_for_gossip(&wrong_scheme_pq, Some(pq_subnet)),
            Err(Error::InvalidSignature)
        ));

        // Valid PQ attestation verifies and emits SingleAttestationPqDas SSE event.
        let verified_pq = chain
            .verify_single_attestation_pq_das_for_gossip(&selected_pq, Some(pq_subnet))
            .unwrap();
        assert!(verified_pq.is_pq());
        let event = sse_rx.try_recv().unwrap();
        assert_eq!(event, EventKind::SingleAttestationPqDas(Box::new(selected_pq.clone())));

        // Dedup keyed on (att_epoch, attester_index) rejects second vote in same epoch 1.
        assert!(matches!(
            chain.verify_single_attestation_pq_das_for_gossip(&selected_pq, Some(pq_subnet)),
            Err(Error::PriorAttestationKnown {
                validator_index: 0,
                epoch,
            }) if epoch == Epoch::new(1)
        ));

        // BLS-active validator: selects BLS, ignores garbage XMSS, verifies cleanly.
        let bls_sig = sign_att_bls(chain, &data, &keypairs[bls_idx]);
        let garbage_xmss = vec![0xba; 2264];
        let bls_sub = SingleAttestationSubmissionPqDas::new(
            bls_ci,
            bls_idx as u64,
            data.clone(),
            Some(bls_sig.as_bytes()),
            Some(&garbage_xmss),
        )
        .unwrap();
        let selected_bls = chain.select_single_attestation_pq_das(&bls_sub).unwrap();
        assert!(selected_bls.signature.is_bls());
        assert_eq!(selected_bls.signature, bls_sig);

        let xmss_only_for_bls = SingleAttestationSubmissionPqDas::new(
            bls_ci,
            bls_idx as u64,
            data.clone(),
            None,
            Some(&garbage_xmss),
        )
        .unwrap();
        assert!(matches!(
            chain.select_single_attestation_pq_das(&xmss_only_for_bls),
            Err(Error::Submission(
                types::SingleAttestationSubmissionError::MissingBlsSignature
            ))
        ));

        let verified_bls = chain
            .verify_single_attestation_pq_das_for_gossip(&selected_bls, None)
            .unwrap();
        assert!(!verified_bls.is_pq());

        // Fresh vote for validator 0 in epoch 2 of the SAME FFG round (target.epoch == 0) succeeds!
        let (slot_ep2, pq_ci_2, pq_subnet_2) =
            find_validator_duty_in_epoch(chain, Epoch::new(2), 0);
        while chain.slot().unwrap() < slot_ep2 {
            harness.advance_slot();
        }
        let data_ep2 = chain
            .produce_unaggregated_attestation(slot_ep2, pq_ci_2)
            .unwrap()
            .data()
            .clone();
        assert_eq!(data_ep2.target.epoch, Epoch::new(0));
        assert_eq!(data_ep2.slot.epoch(spe), Epoch::new(2));
        let att_ep2 = SingleAttestationPqDas {
            committee_index: pq_ci_2,
            attester_index: 0,
            data: data_ep2.clone(),
            signature: sign_att_xmss(chain, &data_ep2, pq_sk, 2),
        };
        assert!(
            chain
                .verify_single_attestation_pq_das_for_gossip(&att_ep2, Some(pq_subnet_2))
                .is_ok()
        );
    }
}
