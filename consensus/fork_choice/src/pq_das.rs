//! PQ-DAS (`pq_das`) fork-choice helpers matching
//! `specs/_features/pq_das/fork-choice.md`.

use proto_array::core::{ProtoArray, VoteTracker};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use types::{
    BeaconState, BeaconStateError, ChainSpec, Checkpoint, CommitteeCache, Epoch, EthSpec, Hash256,
    RelativeEpoch, Slot, SubnetId,
    consts::pq_das::{
        SAMPLED_ABANDONMENT_AGAINST_THRESHOLD_BPS, SAMPLED_ABANDONMENT_MIN_OBSERVATION_BPS,
        SAMPLED_ABANDONMENT_SCALE,
    },
};

pub use state_processing::per_epoch_processing::pq_das::is_supernode_ffg_confirmed;

fn committee_cache_for_epoch<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<Arc<CommitteeCache>, BeaconStateError> {
    if let Ok(rel) = RelativeEpoch::from_epoch(state.current_epoch(), epoch)
        && let Ok(cache) = state.committee_cache(rel)
    {
        return Ok(cache.clone());
    }
    state.initialize_committee_cache(epoch, spec)
}

/// Scale `PROPOSER_SCORE_BOOST` and reorg thresholds to ONE audited committee weight:
/// `total_unslashed_balance // (SLOTS_PER_EPOCH * S)`.
pub fn calculate_committee_fraction_from_state_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    committee_percent: u64,
    spec: &ChainSpec,
) -> Result<u64, BeaconStateError> {
    let current_epoch = state.current_epoch();
    let mut all_active_count = 0usize;
    let mut unslashed_sum = 0u64;
    for validator in state.validators().iter() {
        if validator.is_active_at(current_epoch) {
            all_active_count = all_active_count
                .checked_add(1)
                .ok_or(BeaconStateError::SlotOutOfBounds)?;
            if !validator.slashed {
                unslashed_sum = unslashed_sum.saturating_add(validator.effective_balance);
            }
        }
    }
    let total_balance = std::cmp::max(spec.effective_balance_increment, unslashed_sum);
    let s = E::get_committee_count_per_slot_pq_das(all_active_count, spec)
        .map_err(BeaconStateError::ArithError)? as u64;
    let divisor = E::slots_per_epoch()
        .checked_mul(s)
        .ok_or(BeaconStateError::SlotOutOfBounds)?;
    let audited_committee_weight = total_balance / divisor;
    Ok(((u128::from(audited_committee_weight) * u128::from(committee_percent)) / 100) as u64)
}

/// Measure finalization health in FFG rounds so multi-epoch rounds do not falsely disable
/// proposer reorgs.
pub fn is_finalization_ok_pq_das<E: EthSpec>(
    head_state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let rounds_since_finalization = head_state
        .current_ffg_round()?
        .saturating_sub(head_state.finalized_round()?);
    Ok(rounds_since_finalization <= spec.reorg_max_epochs_since_finalization)
}

/// Compare `head_weight` against `REORG_HEAD_WEIGHT_THRESHOLD` of ONE audited committee,
/// normalizing equivocator stake by `S` and guarding against newly deposited mid-round
/// validators absent from `justified_state`.
pub fn is_head_weak_pq_das<E: EthSpec>(
    head_weight: u64,
    head_state: &BeaconState<E>,
    head_slot: Slot,
    justified_state: &BeaconState<E>,
    equivocating_indices: &BTreeSet<u64>,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let reorg_threshold = calculate_committee_fraction_from_state_pq_das(
        justified_state,
        spec.reorg_head_weight_threshold,
        spec,
    )?;

    let head_epoch = head_slot.epoch(E::slots_per_epoch());
    let cache = committee_cache_for_epoch(head_state, head_epoch, spec)?;
    let committees_per_slot = cache.committees_per_slot();
    let justified_validators = justified_state.validators();

    let mut equivocating_weight = 0u64;
    for c_index in 0..committees_per_slot {
        let Some(committee) = cache.get_beacon_committee(head_slot, c_index) else {
            continue;
        };
        for &index in committee.committee {
            if equivocating_indices.contains(&(index as u64))
                && let Some(validator) = justified_validators.get(index)
            {
                equivocating_weight = equivocating_weight.saturating_add(validator.effective_balance);
            }
        }
    }

    let adjusted_weight = head_weight.saturating_add(equivocating_weight / committees_per_slot);
    Ok(adjusted_weight < reorg_threshold)
}

/// Return the active FFG round target checkpoint on the head branch.
pub fn get_current_target_pq_das<E: EthSpec>(
    proto_array: &ProtoArray,
    head_root: Hash256,
    pulled_up_head_state: &BeaconState<E>,
) -> Result<Option<Checkpoint>, BeaconStateError> {
    let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
    let target_slot = round_start_epoch.start_slot(E::slots_per_epoch());
    Ok(proto_array
        .iter_block_roots(&head_root)
        .find(|(_, slot)| *slot <= target_slot)
        .map(|(root, _)| Checkpoint {
            epoch: round_start_epoch,
            root,
        }))
}

/// Return FFG support for the active FFG round target using LMD-GHOST votes cast in epochs
/// `>= pulled_up_head_state.current_round_start_epoch`.
pub fn get_current_target_score_pq_das<E: EthSpec>(
    proto_array: &ProtoArray,
    votes: &[VoteTracker],
    equivocating_indices: &BTreeSet<u64>,
    head_root: Hash256,
    pulled_up_head_state: &BeaconState<E>,
) -> Result<u64, BeaconStateError> {
    let Some(target) = get_current_target_pq_das(proto_array, head_root, pulled_up_head_state)?
    else {
        return Ok(0);
    };
    let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
    let target_slot = round_start_epoch.start_slot(E::slots_per_epoch());
    let current_epoch = pulled_up_head_state.current_epoch();

    let mut score = 0u64;
    for (index, validator) in pulled_up_head_state.validators().iter().enumerate() {
        if !validator.is_active_at(current_epoch)
            || validator.slashed
            || equivocating_indices.contains(&(index as u64))
        {
            continue;
        }
        let Some(vote) = votes.get(index) else {
            continue;
        };
        let vote_root = vote.current_root();
        let vote_epoch = vote.current_slot().epoch(E::slots_per_epoch());
        if vote_root.is_zero() || vote_epoch < round_start_epoch {
            continue;
        }
        let vote_target_root = proto_array
            .iter_block_roots(&vote_root)
            .find(|(_, slot)| *slot <= target_slot)
            .map(|(root, _)| root);
        if vote_target_root == Some(target.root) {
            score = score.saturating_add(validator.effective_balance);
        }
    }
    Ok(score)
}

/// Conservative high-margin sampled block abandonment ("block disbandonment").
///
/// Returns `true` ONLY when:
/// 1. At least `SAMPLED_ABANDONMENT_MIN_OBSERVATION_BPS` (80%) of the unslashed stake assigned
///    to `sampled_subnets` at `slot` has been observed with verified off-chain votes, AND
/// 2. At least `SAMPLED_ABANDONMENT_AGAINST_THRESHOLD_BPS` (70%) of that observed stake voted
///    AGAINST `block_root`.
pub fn should_abandon_block_from_sampled_subnets<E: EthSpec>(
    state: &BeaconState<E>,
    slot: Slot,
    block_root: Hash256,
    sampled_subnets: &[SubnetId],
    observed_votes: &HashMap<u64, Hash256>,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let epoch = slot.epoch(E::slots_per_epoch());
    let cache = committee_cache_for_epoch(state, epoch, spec)?;
    let committees_per_slot = cache.committees_per_slot();
    let subnet_set: HashSet<SubnetId> = sampled_subnets.iter().copied().collect();
    let validators = state.validators();

    let mut sampled_validators = BTreeSet::new();
    for c_idx in 0..committees_per_slot {
        let subnet = SubnetId::compute_subnet::<E>(slot, c_idx, committees_per_slot, spec)
            .map_err(BeaconStateError::ArithError)?;
        if subnet_set.contains(&subnet)
            && let Some(committee) = cache.get_beacon_committee(slot, c_idx)
        {
            for &index in committee.committee {
                if let Some(validator) = validators.get(index)
                    && !validator.slashed
                {
                    sampled_validators.insert(index);
                }
            }
        }
    }

    if sampled_validators.is_empty() {
        return Ok(false);
    }

    let mut total_sampled_stake = 0u64;
    let mut observed_stake = 0u64;
    let mut against_stake = 0u64;

    for index in sampled_validators {
        let Some(validator) = validators.get(index) else {
            continue;
        };
        let balance = validator.effective_balance;
        total_sampled_stake = total_sampled_stake.saturating_add(balance);
        if let Some(&voted_root) = observed_votes.get(&(index as u64)) {
            observed_stake = observed_stake.saturating_add(balance);
            if voted_root != block_root {
                against_stake = against_stake.saturating_add(balance);
            }
        }
    }

    if total_sampled_stake == 0 {
        return Ok(false);
    }

    let min_observed = u128::from(observed_stake) * u128::from(SAMPLED_ABANDONMENT_SCALE)
        >= u128::from(total_sampled_stake) * u128::from(SAMPLED_ABANDONMENT_MIN_OBSERVATION_BPS);
    if !min_observed {
        return Ok(false);
    }

    Ok(u128::from(against_stake) * u128::from(SAMPLED_ABANDONMENT_SCALE)
        >= u128::from(observed_stake) * u128::from(SAMPLED_ABANDONMENT_AGAINST_THRESHOLD_BPS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttestationFromBlock, ForkChoice, ForkChoiceStore, InvalidAttestation};
    use fixed_bytes::FixedBytesExtended;
    use proto_array::{Block as ProtoBlock, ExecutionStatus, JustifiedBalances};
    use ssz_types::FixedVector;
    use state_processing::{
        common::DepositDataTree,
        epoch_cache::initialize_epoch_cache,
        per_epoch_processing::pq_das::{
            preview_justification_and_finalization, process_justification_and_finalization,
        },
        per_slot_processing,
    };
    use std::time::Duration;
    use tree_hash::TreeHash;
    use types::{
        AttestationData, AttestationShufflingId, BeaconBlockPqDas, Bytes40, ConsensusSignature,
        ConsensusSignatures, Deposit, DepositData, EmptyBlock, ExecutionBlockHash, ForkName,
        IndexedAttestationPqDas, MinimalEthSpec, SignedBeaconBlock, SignedBeaconBlockPqDas,
        test_utils::generate_deterministic_keypairs,
    };

    type E = MinimalEthSpec;
    const ETH: u64 = 1_000_000_000;

    #[derive(Debug)]
    struct TestFcStore {
        current_slot: Slot,
        justified_checkpoint: Checkpoint,
        justified_state_root: Hash256,
        justified_balances: JustifiedBalances,
        finalized_checkpoint: Checkpoint,
        unrealized_justified_checkpoint: Checkpoint,
        unrealized_justified_state_root: Hash256,
        unrealized_finalized_checkpoint: Checkpoint,
        proposer_boost_root: Hash256,
        equivocating_indices: BTreeSet<u64>,
    }

    impl ForkChoiceStore<E> for TestFcStore {
        type Error = String;

        fn get_current_slot(&self) -> Slot {
            self.current_slot
        }
        fn set_current_slot(&mut self, slot: Slot) {
            self.current_slot = slot;
        }
        fn on_verified_block<Payload: types::AbstractExecPayload<E>>(
            &mut self,
            _block: types::BeaconBlockRef<E, Payload>,
            _block_root: Hash256,
            _state: &BeaconState<E>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn justified_checkpoint(&self) -> &Checkpoint {
            &self.justified_checkpoint
        }
        fn justified_state_root(&self) -> Hash256 {
            self.justified_state_root
        }
        fn justified_balances(&self) -> &JustifiedBalances {
            &self.justified_balances
        }
        fn finalized_checkpoint(&self) -> &Checkpoint {
            &self.finalized_checkpoint
        }
        fn unrealized_justified_checkpoint(&self) -> &Checkpoint {
            &self.unrealized_justified_checkpoint
        }
        fn unrealized_justified_state_root(&self) -> Hash256 {
            self.unrealized_justified_state_root
        }
        fn unrealized_finalized_checkpoint(&self) -> &Checkpoint {
            &self.unrealized_finalized_checkpoint
        }
        fn proposer_boost_root(&self) -> Hash256 {
            self.proposer_boost_root
        }
        fn set_finalized_checkpoint(&mut self, checkpoint: Checkpoint) {
            self.finalized_checkpoint = checkpoint;
        }
        fn set_justified_checkpoint(
            &mut self,
            checkpoint: Checkpoint,
            state_root: Hash256,
        ) -> Result<(), Self::Error> {
            self.justified_checkpoint = checkpoint;
            self.justified_state_root = state_root;
            Ok(())
        }
        fn set_unrealized_justified_checkpoint(
            &mut self,
            checkpoint: Checkpoint,
            state_root: Hash256,
        ) {
            self.unrealized_justified_checkpoint = checkpoint;
            self.unrealized_justified_state_root = state_root;
        }
        fn set_unrealized_finalized_checkpoint(&mut self, checkpoint: Checkpoint) {
            self.unrealized_finalized_checkpoint = checkpoint;
        }
        fn set_proposer_boost_root(&mut self, proposer_boost_root: Hash256) {
            self.proposer_boost_root = proposer_boost_root;
        }
        fn equivocating_indices(&self) -> &BTreeSet<u64> {
            &self.equivocating_indices
        }
        fn extend_equivocating_indices(&mut self, indices: impl IntoIterator<Item = u64>) {
            self.equivocating_indices.extend(indices);
        }
    }

    fn make_pq_das_state(num_validators: usize, fork_epoch: u64) -> (BeaconState<E>, ChainSpec) {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_das_fork_epoch = Some(Epoch::new(fork_epoch));
        let keypairs = generate_deterministic_keypairs(num_validators);
        let mut deposit_tree = DepositDataTree::create(&[], 0, types::DEPOSIT_TREE_DEPTH);
        let mut deposits = Vec::with_capacity(num_validators);
        for (i, kp) in keypairs.iter().enumerate() {
            let mut creds = [0u8; 32];
            creds[0] = 0x01;
            creds[31] = (i as u8).wrapping_add(1);
            let mut data = DepositData {
                pubkey: kp.pk.compress(),
                withdrawal_credentials: Hash256::from(creds),
                amount: 32 * ETH,
                signature: bls::SignatureBytes::empty(),
            };
            data.signature = data.create_signature(&kp.sk, &spec);
            deposit_tree.push_leaf(data.tree_hash_root()).unwrap();
            let (_, proof) = deposit_tree.generate_proof(i).unwrap();
            deposits.push(Deposit {
                proof: FixedVector::new(proof).unwrap(),
                data,
            });
        }
        let mut state = state_processing::genesis::initialize_beacon_state_from_eth1::<E>(
            Hash256::repeat_byte(0x55),
            0,
            deposits,
            None,
            &spec,
        )
        .unwrap();
        let target_slot = Epoch::new(fork_epoch).start_slot(E::slots_per_epoch());
        while state.slot() < target_slot {
            per_slot_processing(
                &mut state,
                None,
                state_processing::GloasVerificationContext::FullVerification,
                &spec,
            )
            .unwrap();
        }
        state.build_caches(&spec).unwrap();
        initialize_epoch_cache(&mut state, &spec).unwrap();
        (state, spec)
    }

    fn make_proto_block(
        slot: u64,
        root: u64,
        parent_root: u64,
        target_root: u64,
        cp: Checkpoint,
    ) -> ProtoBlock {
        let id = AttestationShufflingId::from_components(Epoch::new(0), Hash256::ZERO);
        ProtoBlock {
            slot: Slot::new(slot),
            root: Hash256::from_low_u64_be(root),
            parent_root: Some(Hash256::from_low_u64_be(parent_root)),
            state_root: Hash256::ZERO,
            target_root: Hash256::from_low_u64_be(target_root),
            current_epoch_shuffling_id: id.clone(),
            next_epoch_shuffling_id: id,
            justified_checkpoint: cp,
            finalized_checkpoint: cp,
            execution_status: ExecutionStatus::NotYetRevealed(ExecutionBlockHash::from_root(Hash256::from_low_u64_be(
                root,
            ))),
            unrealized_justified_checkpoint: Some(cp),
            unrealized_finalized_checkpoint: Some(cp),
            execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
            execution_payload_block_hash: Some(ExecutionBlockHash::from_root(Hash256::from_low_u64_be(root))),
            proposer_index: Some(0),
            payload_received: false,
            current_ffg_round: 1,
            finalized_round: 0,
        }
    }

    #[test]
    fn validate_on_attestation_pq_das_multi_epoch_round() {
        let (state, spec) = make_pq_das_state(64, 1);
        let anchor_slot = state.slot(); // slot 8 (epoch 1 start)
        let mut anchor_msg = BeaconBlockPqDas::empty(&spec);
        anchor_msg.slot = anchor_slot;
        anchor_msg.state_root = Hash256::repeat_byte(0x01);
        let anchor_block = SignedBeaconBlock::PqDas(SignedBeaconBlockPqDas {
            message: anchor_msg,
            signature: ConsensusSignature::empty(),
        });
        let anchor_root = anchor_block.message().tree_hash_root();
        let cp = Checkpoint {
            epoch: Epoch::new(1),
            root: anchor_root,
        };
        let fc_store = TestFcStore {
            current_slot: Slot::new(25), // epoch 3
            justified_checkpoint: cp,
            justified_state_root: Hash256::repeat_byte(0x01),
            justified_balances: JustifiedBalances::from_justified_state(&state).unwrap(),
            finalized_checkpoint: cp,
            unrealized_justified_checkpoint: cp,
            unrealized_justified_state_root: Hash256::repeat_byte(0x01),
            unrealized_finalized_checkpoint: cp,
            proposer_boost_root: Hash256::ZERO,
            equivocating_indices: BTreeSet::new(),
        };
        let mut fc = ForkChoice::<TestFcStore, E>::from_anchor(
            fc_store,
            anchor_root,
            &anchor_block,
            &state,
            Some(Slot::new(25)),
            &spec,
        )
        .unwrap();

        // Add epoch 2 start (slot 16) and epoch 3 start (slot 24).
        let id = AttestationShufflingId::from_components(Epoch::new(0), Hash256::ZERO);
        let b16 = ProtoBlock {
            parent_root: Some(anchor_root),
            current_epoch_shuffling_id: id.clone(),
            next_epoch_shuffling_id: id,
            ..make_proto_block(16, 16, 0, 16, cp)
        };
        let root_16 = b16.root;
        fc.proto_array_mut()
            .process_block::<E>(b16, Slot::new(16), &spec, Duration::ZERO)
            .unwrap();
        let b24 = make_proto_block(24, 24, 16, 24, cp);
        let root_24 = b24.root;
        fc.proto_array_mut()
            .process_block::<E>(b24, Slot::new(24), &spec, Duration::ZERO)
            .unwrap();

        let make_indexed = |slot: u64, block_root: Hash256, target: Checkpoint, index: u64| {
            types::IndexedAttestation::PqDas(IndexedAttestationPqDas {
                attesting_indices: vec![0].try_into().unwrap(),
                data: AttestationData {
                    slot: Slot::new(slot),
                    index,
                    beacon_block_root: block_root,
                    source: cp,
                    target,
                },
                signature: ConsensusSignatures::<E>::new(vec![ConsensusSignature::empty()])
                    .unwrap(),
            })
        };

        // Multi-epoch round: slot 24 (epoch 3) voting target epoch 1 (anchor_root) succeeds!
        let valid_multi = make_indexed(24, root_24, cp, 0);
        assert!(
            fc.on_attestation(
                Slot::new(25),
                valid_multi.to_ref(),
                AttestationFromBlock::False,
                &spec
            )
            .is_ok()
        );

        // Gossip recency checks att_epoch (epoch 3 == previous_epoch at slot 32 / epoch 4).
        assert!(
            fc.on_attestation(
                Slot::new(32),
                valid_multi.to_ref(),
                AttestationFromBlock::False,
                &spec
            )
            .is_ok()
        );

        // target.epoch < pq_das_fork_epoch (0 < 1) rejected.
        let pre_fork = make_indexed(
            24,
            root_24,
            Checkpoint {
                epoch: Epoch::new(0),
                root: anchor_root,
            },
            0,
        );
        assert!(matches!(
            fc.on_attestation(
                Slot::new(32),
                pre_fork.to_ref(),
                AttestationFromBlock::True,
                &spec
            ),
            Err(crate::Error::InvalidAttestation(
                InvalidAttestation::BadTargetEpoch { .. }
            ))
        ));

        // target.epoch > att_epoch (4 > 3) rejected.
        let future_target = make_indexed(
            24,
            root_24,
            Checkpoint {
                epoch: Epoch::new(4),
                root: root_24,
            },
            0,
        );
        assert!(matches!(
            fc.on_attestation(
                Slot::new(32),
                future_target.to_ref(),
                AttestationFromBlock::True,
                &spec
            ),
            Err(crate::Error::InvalidAttestation(
                InvalidAttestation::BadTargetEpoch { .. }
            ))
        ));

        // Wrong target.root for epoch 1 (root_16 instead of anchor_root) rejected.
        let wrong_target = make_indexed(
            24,
            root_24,
            Checkpoint {
                epoch: Epoch::new(1),
                root: root_16,
            },
            0,
        );
        assert!(matches!(
            fc.on_attestation(
                Slot::new(32),
                wrong_target.to_ref(),
                AttestationFromBlock::True,
                &spec
            ),
            Err(crate::Error::InvalidAttestation(
                InvalidAttestation::InvalidTarget { .. }
            ))
        ));

        // index == 1 requires payload_received.
        let unrevealed_full = make_indexed(24, root_16, cp, 1);
        assert!(matches!(
            fc.on_attestation(
                Slot::new(32),
                unrevealed_full.to_ref(),
                AttestationFromBlock::True,
                &spec
            ),
            Err(crate::Error::InvalidAttestation(
                InvalidAttestation::PayloadNotReceived { .. }
            ))
        ));
        fc.on_payload_envelope_received(
            root_16,
            crate::PayloadVerificationStatus::Verified,
            ExecutionBlockHash::from_root(Hash256::from_low_u64_be(16)),
        )
        .unwrap();
        assert!(
            fc.on_attestation(
                Slot::new(32),
                unrevealed_full.to_ref(),
                AttestationFromBlock::True,
                &spec
            )
            .is_ok()
        );
    }

    #[test]
    fn on_block_pq_das_unrealized_ffg_round_justification_and_finalization() {
        let (mut state, spec) = make_pq_das_state(64, 1);
        if let BeaconState::PqDas(pq) = &mut state {
            pq.current_round_target_root = Hash256::repeat_byte(0x11);
            for i in 0..43 {
                pq.current_round_target_votes.set(i, true).unwrap();
            }
        }
        let snapshot = state.clone();
        let (u_just, u_fin) =
            preview_justification_and_finalization(&state, None, &spec).unwrap();
        // Pure read-only: state must not be mutated.
        assert_eq!(state, snapshot);
        assert_eq!(u_just.epoch, Epoch::new(1));
        assert_eq!(u_just.root, Hash256::repeat_byte(0x11));
        assert_eq!(u_fin.epoch, Epoch::new(0));

        // Matches process_justification_and_finalization for round 1 -> round 2 finalization.
        process_justification_and_finalization(&mut state, &spec).unwrap();
        assert_eq!(state.current_justified_checkpoint(), u_just);
        *state.slot_mut() = Epoch::new(2).start_slot(E::slots_per_epoch());
        state.build_caches(&spec).unwrap();
        state.force_build_total_active_balance_cache(&spec).unwrap();
        if let BeaconState::PqDas(pq) = &mut state {
            pq.current_round_target_root = Hash256::repeat_byte(0x22);
            for i in 0..43 {
                pq.current_round_target_votes.set(i, true).unwrap();
            }
        }
        let (u_just_2, u_fin_2) =
            preview_justification_and_finalization(&state, None, &spec).unwrap();
        assert_eq!(u_just_2.epoch, Epoch::new(2));
        assert_eq!(u_fin_2, u_just);
    }

    #[test]
    fn should_abandon_block_from_sampled_subnets_thresholds() {
        let (mut state, spec) = make_pq_das_state(128, 1);
        let slot = state.slot();
        let cache = state.initialize_committee_cache(state.current_epoch(), &spec).unwrap();
        let committees_per_slot = cache.committees_per_slot();
        assert_eq!(committees_per_slot, 4);

        let mut sampled_subnets = Vec::new();
        let mut all_validators = Vec::new();
        for c_idx in 0..committees_per_slot {
            sampled_subnets
                .push(SubnetId::compute_subnet::<E>(slot, c_idx, committees_per_slot, &spec).unwrap());
            all_validators.extend_from_slice(cache.get_beacon_committee(slot, c_idx).unwrap().committee);
        }
        assert!(all_validators.len() >= 10);

        // Mark last validator slashed so it is excluded from denominator (leaving 15 active).
        let slashed_idx = *all_validators.last().unwrap();
        state.get_validator_mut(slashed_idx).unwrap().slashed = true;
        let active = &all_validators[..all_validators.len() - 1];
        let block_root = Hash256::repeat_byte(0xaa);
        let rival_root = Hash256::repeat_byte(0xbb);

        // Observation < 80% => false even if 100% of observed vote against.
        let mut observed = HashMap::new();
        let below_80 = (active.len() * 80).div_ceil(100) - 1;
        for &idx in &active[..below_80] {
            observed.insert(idx as u64, rival_root);
        }
        assert!(
            !should_abandon_block_from_sampled_subnets(
                &state,
                slot,
                block_root,
                &sampled_subnets,
                &observed,
                &spec
            )
            .unwrap()
        );

        // Observation 100%, <= 69% against => false (no oscillation).
        let mut split = HashMap::new();
        let against_below_70 = active.len() * 69 / 100;
        for (pos, &idx) in active.iter().enumerate() {
            split.insert(
                idx as u64,
                if pos < against_below_70 {
                    rival_root
                } else {
                    block_root
                },
            );
        }
        assert!(
            !should_abandon_block_from_sampled_subnets(
                &state,
                slot,
                block_root,
                &sampled_subnets,
                &split,
                &spec
            )
            .unwrap()
        );

        // Observation 100%, >= 70% against => true.
        let mut against_70 = HashMap::new();
        let need_against = (active.len() * 70).div_ceil(100);
        for (pos, &idx) in active.iter().enumerate() {
            against_70.insert(
                idx as u64,
                if pos < need_against {
                    rival_root
                } else {
                    block_root
                },
            );
        }
        assert!(
            should_abandon_block_from_sampled_subnets(
                &state,
                slot,
                block_root,
                &sampled_subnets,
                &against_70,
                &spec
            )
            .unwrap()
        );
    }

    #[test]
    fn is_supernode_ffg_confirmed_and_is_head_weak_pq_das() {
        let (mut state, spec) = make_pq_das_state(64, 1);
        // 42/64 < 2/3 => false; 43/64 > 2/3 => true.
        assert!(!is_supernode_ffg_confirmed(&state, 0u64..42, &spec).unwrap());
        assert!(is_supernode_ffg_confirmed(&state, 0u64..43, &spec).unwrap());

        // Slashing one voter drops 43 -> 42 active unslashed => false; out-of-range ignored.
        state.get_validator_mut(0).unwrap().slashed = true;
        let mut voters: Vec<u64> = (0u64..43).collect();
        voters.push(999);
        assert!(!is_supernode_ffg_confirmed(&state, voters, &spec).unwrap());

        // Test is_head_weak_pq_das with S = 2 and a newly deposited validator absent from justified_state.
        let (justified_state, spec) = make_pq_das_state(64, 1);
        let mut head_state = justified_state.clone();
        head_state
            .add_pq_das_validator_to_registry(
                bls::PublicKeyBytes::empty(),
                Hash256::ZERO,
                32 * ETH,
                Bytes40::default(),
                types::VrfRoot::ZERO,
                None,
                &spec,
            )
            .unwrap();
        head_state.build_caches(&spec).unwrap();
        let head_slot = head_state.slot();
        let reorg_threshold = calculate_committee_fraction_from_state_pq_das(
            &justified_state,
            spec.reorg_head_weight_threshold,
            &spec,
        )
        .unwrap();
        assert!(is_head_weak_pq_das(
            reorg_threshold.saturating_sub(1),
            &head_state,
            head_slot,
            &justified_state,
            &BTreeSet::new(),
            &spec
        )
        .unwrap());

        // Marking committee members (plus mid-round validator 64, safely ignored) equivocating
        // lifts head_weight above threshold by equivocating_weight / S.
        let cache = head_state
            .initialize_committee_cache(head_state.current_epoch(), &spec)
            .unwrap();
        let c0 = cache.get_beacon_committee(head_slot, 0).unwrap().committee.to_vec();
        let mut equiv: BTreeSet<u64> = c0.iter().map(|&i| i as u64).collect();
        equiv.insert(64);
        assert!(!is_head_weak_pq_das(
            reorg_threshold.saturating_sub(1),
            &head_state,
            head_slot,
            &justified_state,
            &equiv,
            &spec
        )
        .unwrap());

        // Finalization health measured in FFG rounds.
        assert!(is_finalization_ok_pq_das(&head_state, &spec).unwrap());
    }
}
