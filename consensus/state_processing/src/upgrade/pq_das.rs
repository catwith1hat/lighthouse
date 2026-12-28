use std::mem;

use milhouse::{ProgressiveList, Vector};
use safe_arith::SafeArith;
use ssz::ProgressiveBitList;
use ssz_types::{BitVector, FixedVector};
use types::{
    AuditedSlot, BeaconState, BeaconStateError as Error, BeaconStatePqDas, BuilderPqDas, Bytes40,
    ChainSpec, EthSpec, Fork, Hash256, ParticipationFlags, Slot, ValidatorPqDas, VrfRoot,
};

/// Transform a `Gloas` state into a `PqDas` state in place.
pub fn upgrade_to_pq_das<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let post = upgrade_state_to_pq_das(pre_state, spec)?;
    *pre_state = post;
    Ok(())
}

/// Transform a `Gloas` state into a `PqDas` state (single-fork upgrade directly from Gloas).
pub fn upgrade_state_to_pq_das<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, Error> {
    let epoch = pre_state.current_epoch();
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let ptc_size_pq_das = E::ptc_size_pq_das();
    let pre = pre_state.as_gloas_mut()?;

    let validators_len = pre.validators.len();
    let validators: Vec<ValidatorPqDas> = pre
        .validators
        .iter()
        .map(|v| {
            let mut validator = v.clone();
            validator.pq_pubkey = Bytes40::ZERO;
            validator.vrf_root = VrfRoot::ZERO;
            validator.pq_activation_epoch = None;
            ValidatorPqDas::from(validator)
        })
        .collect();
    let builders: Vec<BuilderPqDas> = pre
        .builders
        .iter()
        .map(|b| {
            let mut builder = b.clone();
            builder.pq_pubkey = Bytes40::ZERO;
            builder.pq_activation_epoch = None;
            BuilderPqDas::from(builder)
        })
        .collect();

    let empty_participation = vec![ParticipationFlags::default(); validators_len];
    let empty_votes = ProgressiveBitList::with_capacity(validators_len);
    let empty_audited = vec![
        AuditedSlot {
            slot: Slot::new(0),
            committee_index: 0,
            committee_count: 1,
            audited: false,
        };
        E::audited_slots_length()
    ];

    // Preserve the previous epoch's PTC entries truncated to `PTC_SIZE_PQ_DAS`.
    // Remaining epochs are recomputed below once the `PqDas` state is built so
    // `compute_ptc_with_cache` uses the dynamic `pq_das` committee count and size.
    let mut ptc_entries = Vec::with_capacity(E::ptc_window_length());
    for offset in 0..slots_per_epoch {
        let prev = pre
            .ptc_window
            .get(offset)
            .ok_or(Error::SlotOutOfBounds)?;
        let truncated: Vec<u64> = prev.iter().take(ptc_size_pq_das).copied().collect();
        ptc_entries.push(FixedVector::new(truncated)?);
    }
    while ptc_entries.len() < E::ptc_window_length() {
        ptc_entries.push(FixedVector::from_elem(0));
    }

    let mut post = BeaconState::PqDas(BeaconStatePqDas {
        // Versioning
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: spec.pq_das_fork_version,
            epoch,
        },
        // History
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: mem::take(&mut pre.historical_roots),
        // Eth1
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: mem::take(&mut pre.eth1_data_votes),
        eth1_deposit_index: pre.eth1_deposit_index,
        // Registry
        validators: ProgressiveList::try_from_iter(validators)?,
        balances: ProgressiveList::try_from_iter(pre.balances.iter().copied())?,
        // Randomness
        randao_mixes: pre.randao_mixes.clone(),
        // Slashings
        slashings: pre.slashings.clone(),
        // Participation (cleared at fork boundary per spec)
        previous_epoch_participation: ProgressiveList::try_from_iter(
            empty_participation.iter().copied(),
        )?,
        current_epoch_participation: ProgressiveList::try_from_iter(empty_participation)?,
        // Finality
        justification_bits: BitVector::new(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        // Inactivity
        inactivity_scores: ProgressiveList::try_from_iter(pre.inactivity_scores.iter().copied())?,
        // Capella
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // Electra
        deposit_requests_start_index: pre.deposit_requests_start_index,
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: ProgressiveList::try_from_iter(pre.pending_deposits.iter().cloned())?,
        pending_partial_withdrawals: ProgressiveList::try_from_iter(
            pre.pending_partial_withdrawals.iter().cloned(),
        )?,
        pending_consolidations: ProgressiveList::try_from_iter(
            pre.pending_consolidations.iter().cloned(),
        )?,
        // Fulu
        proposer_lookahead: mem::take(&mut pre.proposer_lookahead),
        // Gloas
        builders: ProgressiveList::try_from_iter(builders)?,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: ProgressiveList::try_from_iter(
            pre.builder_pending_withdrawals.iter().cloned(),
        )?,
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        latest_block_hash: pre.latest_block_hash,
        payload_expected_withdrawals: ProgressiveList::try_from_iter(
            pre.payload_expected_withdrawals.iter().cloned(),
        )?,
        ptc_window: Vector::new(ptc_entries)?,
        // PQ-DAS
        audited_slots: FixedVector::new(empty_audited)?,
        previous_round_target_votes: empty_votes.clone(),
        current_round_target_votes: empty_votes,
        current_ffg_round: 1,
        previous_round_start_epoch: E::genesis_epoch(),
        current_round_start_epoch: epoch,
        previous_round_target_root: Hash256::ZERO,
        current_round_target_root: Hash256::ZERO,
        previous_justified_round: 0,
        current_justified_round: 0,
        finalized_round: 0,
        // Caches: reset committee_caches (different committee count formula) and
        // progressive_balances_cache (participation flags were wiped to zero).
        total_active_balance: None,
        committee_caches: Default::default(),
        progressive_balances_cache: Default::default(),
        pubkey_cache: mem::take(&mut pre.pubkey_cache),
        exit_cache: mem::take(&mut pre.exit_cache),
        slashings_cache: mem::take(&mut pre.slashings_cache),
        epoch_cache: Default::default(),
    });

    // Recompute current + lookahead PTC entries using the PQ-DAS committee count and size.
    let effective_balances: Vec<u64> = post
        .validators()
        .iter()
        .map(|validator| validator.effective_balance)
        .collect();
    let mut ptcs = post.ptc_window_pq_das()?.iter().take(slots_per_epoch).cloned().collect::<Vec<_>>();
    for e in 0..=spec.min_seed_lookahead.as_u64() {
        let target_epoch = epoch.safe_add(e)?;
        let committee_cache = post.initialize_committee_cache_for_lookahead(target_epoch, spec)?;
        let start_slot = target_epoch.start_slot(E::slots_per_epoch());
        for i in 0..slots_per_epoch {
            let slot = start_slot.safe_add(i as u64)?;
            let ptc =
                post.compute_ptc_with_cache(slot, &committee_cache, &effective_balances, spec)?;
            let ptc_u64: Vec<u64> = ptc.into_iter().map(|v| v as u64).collect();
            ptcs.push(FixedVector::new(ptc_u64)?);
        }
    }
    if let BeaconState::PqDas(state) = &mut post {
        state.ptc_window = Vector::new(ptcs)?;
    }

    Ok(post)
}
