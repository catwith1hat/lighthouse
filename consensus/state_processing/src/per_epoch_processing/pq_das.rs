//! PQ-DAS (`pq_das`) epoch processing: cumulative Casper FFG rounds, audited-only
//! inactivity updates and rewards/penalties, audited-committee builder pending payment
//! settlement, audited-slots rotation, and EIP-8365 / PQ-native pending deposits.

use std::collections::{BTreeSet, HashMap};

use milhouse::Vector;
use safe_arith::SafeArith;
use ssz::ProgressiveBitList;
use ssz_types::FixedVector;
use types::{
    AuditedSlot, BeaconState, BeaconStateError, BuilderPendingPayment, Bytes40, ChainSpec,
    Checkpoint, DepositData, EthSpec, ForkName, Hash256, PendingDeposit, Slot, VrfRoot,
    consts::{
        altair::{NUM_FLAG_INDICES, TIMELY_HEAD_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX, WEIGHT_DENOMINATOR},
        pq_das::{
            PARTICIPATION_FLAG_WEIGHTS as PARTICIPATION_FLAG_WEIGHTS_PQ_DAS, XMSS_DEPOSIT_PREFIX,
        },
    },
    pubkey_xmss_bytes,
};

use crate::{
    common::{decrease_balance, increase_balance},
    per_block_processing::is_valid_deposit_signature,
    per_epoch_processing::Error,
};

/// Return the combined effective balance of active, unslashed validators that recorded a
/// distinct audited `TIMELY_TARGET` vote in `votes` (`0` if none).
pub fn get_round_target_balance<E: EthSpec>(
    state: &BeaconState<E>,
    votes: &ProgressiveBitList,
    spec: &ChainSpec,
) -> Result<u64, Error> {
    let current_epoch = state.current_epoch();
    let mut sum = 0u64;
    let mut any = false;
    for (i, validator) in state.validators().iter().enumerate() {
        if validator.is_active_at(current_epoch)
            && !validator.slashed
            && i < votes.len()
            && votes.get(i).unwrap_or(false)
        {
            sum.safe_add_assign(validator.effective_balance)?;
            any = true;
        }
    }
    if !any {
        Ok(0)
    } else {
        Ok(std::cmp::max(spec.effective_balance_increment, sum))
    }
}

/// Close the current FFG round once cumulative audited target votes reach >= 2/3 of total active
/// stake, OR when the round hits its `3 * S` epoch timeout (`1` epoch when `S == 1`).
pub fn process_justification_and_finalization<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_epoch = state.current_epoch();
    let total_active_balance = state.get_total_active_balance()?;
    let max_ffg_round_epochs = state.get_max_ffg_round_epochs(spec)?;

    let (current_target_balance, previous_target_balance, epochs_elapsed) = match &*state {
        BeaconState::PqDas(pq_state) => {
            let curr = get_round_target_balance(state, &pq_state.current_round_target_votes, spec)?;
            let prev =
                get_round_target_balance(state, &pq_state.previous_round_target_votes, spec)?;
            let elapsed = current_epoch
                .as_u64()
                .safe_sub(pq_state.current_round_start_epoch.as_u64())?
                .safe_add(1)?;
            (curr, prev, elapsed)
        }
        _ => return Err(Error::BeaconStateError(BeaconStateError::IncorrectStateVariant)),
    };

    let reached_supermajority =
        u128::from(current_target_balance) * 3 >= u128::from(total_active_balance) * 2;
    let timed_out = epochs_elapsed >= max_ffg_round_epochs;
    if !(reached_supermajority || timed_out) {
        return Ok(());
    }

    let BeaconState::PqDas(pq_state) = state else {
        return Err(Error::BeaconStateError(BeaconStateError::IncorrectStateVariant));
    };

    let current_round = pq_state.current_ffg_round;
    let old_prev_cp = pq_state.previous_justified_checkpoint;
    let old_curr_cp = pq_state.current_justified_checkpoint;
    let old_prev_round = pq_state.previous_justified_round;
    let old_curr_round = pq_state.current_justified_round;

    // Shift justification window.
    pq_state.previous_justified_checkpoint = pq_state.current_justified_checkpoint;
    pq_state.previous_justified_round = pq_state.current_justified_round;
    pq_state.justification_bits.shift_up(1)?;
    pq_state.justification_bits.set(0, false)?;

    if current_round > 1
        && u128::from(previous_target_balance) * 3 >= u128::from(total_active_balance) * 2
    {
        pq_state.current_justified_checkpoint = Checkpoint {
            epoch: pq_state.previous_round_start_epoch,
            root: pq_state.previous_round_target_root,
        };
        pq_state.current_justified_round = current_round.safe_sub(1)?;
        pq_state.justification_bits.set(1, true)?;
    }

    if reached_supermajority {
        pq_state.current_justified_checkpoint = Checkpoint {
            epoch: pq_state.current_round_start_epoch,
            root: pq_state.current_round_target_root,
        };
        pq_state.current_justified_round = current_round;
        pq_state.justification_bits.set(0, true)?;
    }

    let bit = |i: usize| -> Result<bool, Error> {
        pq_state
            .justification_bits
            .get(i)
            .map_err(Error::InvalidJustificationBit)
    };

    // Standard 4-case Casper FFG finalization on round numbers.
    if bit(1)? && bit(2)? && bit(3)? && old_prev_round > 0 && old_prev_round.safe_add(3)? == current_round {
        pq_state.finalized_checkpoint = old_prev_cp;
        pq_state.finalized_round = old_prev_round;
    }
    if bit(1)? && bit(2)? && old_prev_round > 0 && old_prev_round.safe_add(2)? == current_round {
        pq_state.finalized_checkpoint = old_prev_cp;
        pq_state.finalized_round = old_prev_round;
    }
    if bit(0)? && bit(1)? && bit(2)? && old_curr_round > 0 && old_curr_round.safe_add(2)? == current_round {
        pq_state.finalized_checkpoint = old_curr_cp;
        pq_state.finalized_round = old_curr_round;
    }
    if bit(0)? && bit(1)? && old_curr_round > 0 && old_curr_round.safe_add(1)? == current_round {
        pq_state.finalized_checkpoint = old_curr_cp;
        pq_state.finalized_round = old_curr_round;
    }

    // Rotate FFG round state for `next_epoch = current_epoch + 1`.
    let validators_len = pq_state.validators.len();
    pq_state.previous_round_target_votes = std::mem::replace(
        &mut pq_state.current_round_target_votes,
        ProgressiveBitList::with_capacity(validators_len),
    );
    pq_state.previous_round_start_epoch = pq_state.current_round_start_epoch;
    pq_state.previous_round_target_root = pq_state.current_round_target_root;
    pq_state.current_ffg_round = current_round.safe_add(1)?;
    pq_state.current_round_start_epoch = current_epoch.safe_add(1)?;
    pq_state.current_round_target_root = Hash256::ZERO;

    Ok(())
}

/// Pure read-only preview of `process_justification_and_finalization` for fork-choice unrealized
/// checkpoints without mutating `state`.
pub fn preview_justification_and_finalization<E: EthSpec>(
    state: &BeaconState<E>,
    block_root: Option<Hash256>,
    spec: &ChainSpec,
) -> Result<(Checkpoint, Checkpoint), Error> {
    let BeaconState::PqDas(pq_state) = state else {
        return Err(Error::BeaconStateError(
            BeaconStateError::IncorrectStateVariant,
        ));
    };

    let current_epoch = state.current_epoch();
    let total_active_balance = match state.get_total_active_balance() {
        Ok(total) => total,
        Err(BeaconStateError::TotalActiveBalanceCacheUninitialized) => {
            let mut sum = 0u64;
            for validator in state.validators().iter() {
                if validator.is_active_at(current_epoch) {
                    sum.safe_add_assign(validator.effective_balance)?;
                }
            }
            std::cmp::max(spec.effective_balance_increment, sum)
        }
        Err(e) => return Err(Error::BeaconStateError(e)),
    };

    let max_ffg_round_epochs = state.get_max_ffg_round_epochs(spec)?;
    let current_target_balance =
        get_round_target_balance(state, &pq_state.current_round_target_votes, spec)?;
    let previous_target_balance =
        get_round_target_balance(state, &pq_state.previous_round_target_votes, spec)?;
    let epochs_elapsed = current_epoch
        .as_u64()
        .safe_sub(pq_state.current_round_start_epoch.as_u64())?
        .safe_add(1)?;

    let reached_supermajority =
        u128::from(current_target_balance) * 3 >= u128::from(total_active_balance) * 2;
    let timed_out = epochs_elapsed >= max_ffg_round_epochs;
    if !(reached_supermajority || timed_out) {
        return Ok((
            pq_state.current_justified_checkpoint,
            pq_state.finalized_checkpoint,
        ));
    }

    let current_round = pq_state.current_ffg_round;
    let old_prev_cp = pq_state.previous_justified_checkpoint;
    let old_curr_cp = pq_state.current_justified_checkpoint;
    let old_prev_round = pq_state.previous_justified_round;
    let old_curr_round = pq_state.current_justified_round;

    let mut current_justified_checkpoint = pq_state.current_justified_checkpoint;
    let mut finalized_checkpoint = pq_state.finalized_checkpoint;
    let mut justification_bits = pq_state.justification_bits.clone();

    justification_bits.shift_up(1)?;
    justification_bits.set(0, false)?;

    if current_round > 1
        && u128::from(previous_target_balance) * 3 >= u128::from(total_active_balance) * 2
    {
        current_justified_checkpoint = Checkpoint {
            epoch: pq_state.previous_round_start_epoch,
            root: pq_state.previous_round_target_root,
        };
        justification_bits.set(1, true)?;
    }

    if reached_supermajority {
        let target_root = if pq_state.current_round_target_root != Hash256::ZERO {
            pq_state.current_round_target_root
        } else if state.slot() == pq_state.current_round_start_epoch.start_slot(E::slots_per_epoch())
        {
            block_root.unwrap_or(Hash256::ZERO)
        } else {
            state
                .get_block_root_at_epoch(pq_state.current_round_start_epoch)
                .copied()
                .unwrap_or(Hash256::ZERO)
        };
        current_justified_checkpoint = Checkpoint {
            epoch: pq_state.current_round_start_epoch,
            root: target_root,
        };
        justification_bits.set(0, true)?;
    }

    let bit = |i: usize| -> Result<bool, Error> {
        justification_bits
            .get(i)
            .map_err(Error::InvalidJustificationBit)
    };

    if bit(1)?
        && bit(2)?
        && bit(3)?
        && old_prev_round > 0
        && old_prev_round.safe_add(3)? == current_round
    {
        finalized_checkpoint = old_prev_cp;
    }
    if bit(1)?
        && bit(2)?
        && old_prev_round > 0
        && old_prev_round.safe_add(2)? == current_round
    {
        finalized_checkpoint = old_prev_cp;
    }
    if bit(0)?
        && bit(1)?
        && bit(2)?
        && old_curr_round > 0
        && old_curr_round.safe_add(2)? == current_round
    {
        finalized_checkpoint = old_curr_cp;
    }
    if bit(0)?
        && bit(1)?
        && old_curr_round > 0
        && old_curr_round.safe_add(1)? == current_round
    {
        finalized_checkpoint = old_curr_cp;
    }

    Ok((current_justified_checkpoint, finalized_checkpoint))
}

/// Return `true` iff an exchange/bridge supernode subscribing to all `PQ_DAS_SUBNET_COUNT`
/// subnets has observed verified slashable target votes from >= 2/3 of total active effective
/// balance.
pub fn is_supernode_ffg_confirmed<E: EthSpec>(
    state: &BeaconState<E>,
    supernode_target_votes: impl IntoIterator<Item = u64>,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let epoch = state.current_epoch();
    let validators = state.validators();
    let mut active_unslashed_voters = BTreeSet::new();
    for idx in supernode_target_votes {
        let idx = idx as usize;
        if let Some(validator) = validators.get(idx)
            && validator.is_active_at(epoch)
            && !validator.slashed
        {
            active_unslashed_voters.insert(idx);
        }
    }
    if active_unslashed_voters.is_empty() {
        return Ok(false);
    }

    let mut raw_voted = 0u64;
    for idx in active_unslashed_voters {
        if let Some(validator) = validators.get(idx) {
            raw_voted.safe_add_assign(validator.effective_balance)?;
        }
    }
    let voted_balance = std::cmp::max(spec.effective_balance_increment, raw_voted);

    let total_active_balance = match state.get_total_active_balance() {
        Ok(total) => total,
        Err(BeaconStateError::TotalActiveBalanceCacheUninitialized) => {
            let mut sum = 0u64;
            for validator in validators.iter() {
                if validator.is_active_at(epoch) {
                    sum.safe_add_assign(validator.effective_balance)?;
                }
            }
            std::cmp::max(spec.effective_balance_increment, sum)
        }
        Err(e) => return Err(e),
    };

    Ok(u128::from(voted_balance) * 3 >= u128::from(total_active_balance) * 2)
}

/// Collect the deduplicated map of `(validator_index -> committee_count)` audited in
/// `previous_epoch`.
fn audited_indices_previous_epoch<E: EthSpec>(
    state: &BeaconState<E>,
) -> Result<HashMap<usize, u64>, Error> {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let BeaconState::PqDas(pq_state) = state else {
        return Err(Error::BeaconStateError(BeaconStateError::IncorrectStateVariant));
    };
    let mut audited = HashMap::new();
    for entry in pq_state.audited_slots.iter().take(slots_per_epoch) {
        if !entry.audited {
            continue;
        }
        let committee = state.get_beacon_committee(entry.slot, entry.committee_index)?;
        for &index in committee.committee {
            audited.insert(index, entry.committee_count);
        }
    }
    Ok(audited)
}

/// Update inactivity scores ONLY for validators audited in `previous_epoch`.
pub fn process_inactivity_updates<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let previous_epoch = state.previous_epoch();
    let Some(fork_epoch) = spec.pq_das_fork_epoch else {
        return Ok(());
    };
    if previous_epoch < fork_epoch {
        return Ok(());
    }
    let in_leak = state.is_in_inactivity_leak(previous_epoch, spec)?;
    let audited = audited_indices_previous_epoch(state)?;
    let mut updates = Vec::with_capacity(audited.len());

    for index in audited.into_keys() {
        let participated = state
            .previous_epoch_participation()?
            .get(index)
            .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
            .has_flag(TIMELY_TARGET_FLAG_INDEX)?;
        let slashed = state.get_validator(index)?.slashed;
        let mut score = state.get_inactivity_score(index)?;
        if participated && !slashed {
            score = score.saturating_sub(1);
        } else {
            score = score.safe_add(spec.inactivity_score_bias)?;
        }
        if !in_leak {
            score = score.saturating_sub(spec.inactivity_score_recovery_rate);
        }
        updates.push((index, score));
    }

    for (index, score) in updates {
        *state.get_inactivity_score_mut(index)? = score;
    }
    Ok(())
}

/// Compute `pq_das` rewards and penalties for `flag_index` (audited-only, `S`-scaled,
/// slashed unwithdrawable validators pay 1x penalty).
pub fn get_flag_index_deltas<E: EthSpec>(
    state: &BeaconState<E>,
    flag_index: usize,
    spec: &ChainSpec,
) -> Result<(Vec<u64>, Vec<u64>), Error> {
    let validators_len = state.validators().len();
    let mut rewards = vec![0u64; validators_len];
    let mut penalties = vec![0u64; validators_len];
    let previous_epoch = state.previous_epoch();
    let Some(fork_epoch) = spec.pq_das_fork_epoch else {
        return Ok((rewards, penalties));
    };
    if previous_epoch < fork_epoch {
        return Ok((rewards, penalties));
    }

    let weight = *PARTICIPATION_FLAG_WEIGHTS_PQ_DAS
        .get(flag_index)
        .ok_or(Error::InvalidFlagIndex(flag_index))?;
    let audited_indices = audited_indices_previous_epoch(state)?;
    let in_leak = state.is_in_inactivity_leak(previous_epoch, spec)?;

    if !audited_indices.is_empty() {
        let mut audited_balance = 0u64;
        let mut participating_balance = 0u64;
        let mut unslashed_participating = Vec::new();

        for (&index, _) in &audited_indices {
            let validator = state.get_validator(index)?;
            audited_balance.safe_add_assign(validator.effective_balance)?;
            let has_flag = state
                .previous_epoch_participation()?
                .get(index)
                .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
                .has_flag(flag_index)?;
            if has_flag && !validator.slashed {
                participating_balance.safe_add_assign(validator.effective_balance)?;
                unslashed_participating.push(index);
            }
        }

        let audited_increments =
            std::cmp::max(spec.effective_balance_increment, audited_balance)
                .safe_div(spec.effective_balance_increment)?;
        let participating_increments = if unslashed_participating.is_empty() {
            0
        } else {
            std::cmp::max(spec.effective_balance_increment, participating_balance)
                .safe_div(spec.effective_balance_increment)?
        };
        let participating_set: BTreeSet<usize> = unslashed_participating.into_iter().collect();

        for (&index, &s_mult) in &audited_indices {
            let validator = state.get_validator(index)?;
            if validator.slashed {
                continue;
            }
            let base_reward = state.get_base_reward(index)?;
            if participating_set.contains(&index) {
                if !in_leak {
                    let num = u128::from(base_reward)
                        * u128::from(weight)
                        * u128::from(participating_increments);
                    let scaled = (num / u128::from(audited_increments)) * u128::from(s_mult);
                    let flag_reward = (scaled / u128::from(WEIGHT_DENOMINATOR)) as u64;
                    rewards[index] = rewards[index].safe_add(flag_reward)?;
                }
            } else if flag_index != TIMELY_HEAD_FLAG_INDEX {
                let penalty = (u128::from(base_reward) * u128::from(weight) * u128::from(s_mult)
                    / u128::from(WEIGHT_DENOMINATOR)) as u64;
                penalties[index] = penalties[index].safe_add(penalty)?;
            }
        }
    }

    if flag_index != TIMELY_HEAD_FLAG_INDEX {
        let next_epoch = previous_epoch.safe_add(1)?;
        for (index, validator) in state.validators().iter().enumerate() {
            if validator.slashed && next_epoch < validator.withdrawable_epoch {
                let base_reward = state.get_base_reward(index)?;
                let penalty = (u128::from(base_reward) * u128::from(weight)
                    / u128::from(WEIGHT_DENOMINATOR)) as u64;
                penalties[index] = penalties[index].safe_add(penalty)?;
            }
        }
    }

    Ok((rewards, penalties))
}

/// Apply inactivity penalties ONLY to validators audited in `previous_epoch` that missed
/// `TIMELY_TARGET` (or are slashed), scaled by `entry.committee_count`.
pub fn get_inactivity_penalty_deltas<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(Vec<u64>, Vec<u64>), Error> {
    let validators_len = state.validators().len();
    let rewards = vec![0u64; validators_len];
    let mut penalties = vec![0u64; validators_len];
    let previous_epoch = state.previous_epoch();
    let Some(fork_epoch) = spec.pq_das_fork_epoch else {
        return Ok((rewards, penalties));
    };
    if previous_epoch < fork_epoch {
        return Ok((rewards, penalties));
    }

    let penalty_denominator = u128::from(spec.inactivity_score_bias)
        * u128::from(spec.inactivity_penalty_quotient_for_fork(ForkName::PqDas));
    let audited_indices = audited_indices_previous_epoch(state)?;

    for (index, s_mult) in audited_indices {
        let participated = state
            .previous_epoch_participation()?
            .get(index)
            .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
            .has_flag(TIMELY_TARGET_FLAG_INDEX)?;
        let validator = state.get_validator(index)?;
        if participated && !validator.slashed {
            continue;
        }
        let score = state.get_inactivity_score(index)?;
        let penalty_numerator =
            u128::from(validator.effective_balance) * u128::from(score) * u128::from(s_mult);
        let penalty = (penalty_numerator / penalty_denominator) as u64;
        penalties[index] = penalties[index].safe_add(penalty)?;
    }

    Ok((rewards, penalties))
}

/// Apply all `pq_das` rewards and penalties (flag deltas + inactivity penalty deltas).
pub fn process_rewards_and_penalties<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    if state.current_epoch() == E::genesis_epoch() {
        return Ok(());
    }

    let mut deltas = Vec::with_capacity(NUM_FLAG_INDICES + 1);
    for flag_index in 0..NUM_FLAG_INDICES {
        deltas.push(get_flag_index_deltas(state, flag_index, spec)?);
    }
    deltas.push(get_inactivity_penalty_deltas(state, spec)?);

    let validators_len = state.validators().len();
    for (rewards, penalties) in deltas {
        for index in 0..validators_len {
            increase_balance(state, index, rewards[index])?;
            decrease_balance(state, index, penalties[index])?;
        }
    }
    Ok(())
}

/// Settle ePBS builder pending payments from `previous_epoch` using pre-EB-update balances.
///
/// Pre-fork Gloas payments use the Gloas per-slot quorum; post-fork payments use 60% of the
/// slot's secret-audited committee balance.
pub fn process_builder_pending_payments<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let previous_epoch = state.previous_epoch();
    let is_post_fork = spec
        .pq_das_fork_epoch
        .is_some_and(|fork_epoch| previous_epoch >= fork_epoch);

    let mut to_withdraw = Vec::new();
    if !is_post_fork {
        let per_slot_balance = state
            .get_total_active_balance()?
            .safe_div(E::slots_per_epoch())?;
        let gloas_quorum = (u128::from(per_slot_balance)
            * u128::from(spec.builder_payment_threshold_numerator)
            / u128::from(spec.builder_payment_threshold_denominator)) as u64;
        for payment in state.builder_pending_payments()?.iter().take(slots_per_epoch) {
            if payment.withdrawal.amount > 0 && payment.weight >= gloas_quorum {
                to_withdraw.push(payment.withdrawal.clone());
            }
        }
    } else {
        for slot_offset in 0..slots_per_epoch {
            let (payment_withdrawal, payment_weight) = {
                let payment = state
                    .builder_pending_payments()?
                    .get(slot_offset)
                    .ok_or(BeaconStateError::InvalidBuilderPendingPaymentsIndex(slot_offset))?;
                (payment.withdrawal.clone(), payment.weight)
            };
            let entry = match &*state {
                BeaconState::PqDas(pq_state) => pq_state
                    .audited_slots
                    .get(slot_offset)
                    .cloned()
                    .ok_or(BeaconStateError::SlotOutOfBounds)?,
                _ => return Err(Error::BeaconStateError(BeaconStateError::IncorrectStateVariant)),
            };
            if payment_withdrawal.amount > 0 && entry.audited {
                let committee = state.get_beacon_committee(entry.slot, entry.committee_index)?;
                let unique: BTreeSet<usize> = committee.committee.iter().copied().collect();
                let mut raw_balance = 0u64;
                for idx in unique {
                    raw_balance.safe_add_assign(state.get_effective_balance(idx)?)?;
                }
                let committee_balance =
                    std::cmp::max(spec.effective_balance_increment, raw_balance);
                let quorum = (u128::from(committee_balance)
                    * u128::from(spec.builder_payment_threshold_numerator)
                    / u128::from(spec.builder_payment_threshold_denominator))
                    as u64;
                if payment_weight >= quorum {
                    to_withdraw.push(payment_withdrawal);
                }
            }
        }
    }

    for withdrawal in to_withdraw {
        state.builder_pending_withdrawals_mut()?.push(withdrawal)?;
    }

    let updated_payments: Vec<BuilderPendingPayment> = state
        .builder_pending_payments()?
        .iter()
        .skip(slots_per_epoch)
        .cloned()
        .chain((0..slots_per_epoch).map(|_| BuilderPendingPayment::default()))
        .collect();
    *state.builder_pending_payments_mut()? = Vector::new(updated_payments)?;

    Ok(())
}

/// Rotate the two-epoch `audited_slots` ring buffer at the epoch boundary.
pub fn process_audited_slots_reset<E: EthSpec>(state: &mut BeaconState<E>) -> Result<(), Error> {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let BeaconState::PqDas(pq_state) = state else {
        return Err(Error::BeaconStateError(BeaconStateError::IncorrectStateVariant));
    };
    let mut rotated: Vec<AuditedSlot> = pq_state
        .audited_slots
        .iter()
        .skip(slots_per_epoch)
        .cloned()
        .chain((0..slots_per_epoch).map(|_| AuditedSlot {
            slot: Slot::new(0),
            committee_index: 0,
            committee_count: 1,
            audited: false,
        }))
        .collect();
    if rotated.len() != E::audited_slots_length() {
        rotated.resize(
            E::audited_slots_length(),
            AuditedSlot {
                slot: Slot::new(0),
                committee_index: 0,
                committee_count: 1,
                audited: false,
            },
        );
    }
    pq_state.audited_slots = FixedVector::new(rotated)?;
    Ok(())
}

/// Apply a pending deposit in `pq_das`:
/// - rejects new `0x00` BLS-credential validators (EIP-8365)
/// - accepts direct PQ-native deposits (`pubkey[..8] == XMSS_DEPOSIT_PREFIX`), immediately PQ-active
/// - accepts standard BLS deposits with valid PoP
pub fn apply_pending_deposit_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    spec: &ChainSpec,
) -> Result<Option<usize>, Error> {
    if let Some(validator_index) = state.get_validator_index(&deposit.pubkey)? {
        state
            .get_balance_mut(validator_index)?
            .safe_add_assign(deposit.amount)?;
        return Ok(None);
    }

    if deposit.withdrawal_credentials.as_slice().first() == Some(&spec.bls_withdrawal_prefix_byte) {
        return Ok(None);
    }

    if deposit.pubkey.serialize().starts_with(&XMSS_DEPOSIT_PREFIX) {
        let xmss_pubkey = Bytes40::from(pubkey_xmss_bytes(&deposit.pubkey).to_bytes());
        let vrf_root = VrfRoot::from_slice(&deposit.signature.serialize()[..40]);
        if xmss_pubkey == Bytes40::ZERO || vrf_root == VrfRoot::ZERO {
            return Ok(None);
        }
        if state.validators().iter().any(|v| v.pq_pubkey == xmss_pubkey) {
            return Ok(None);
        }
        let validator_index = state.add_pq_das_validator_to_registry(
            deposit.pubkey,
            deposit.withdrawal_credentials,
            deposit.amount,
            xmss_pubkey,
            vrf_root,
            Some(E::genesis_epoch()),
            spec,
        )?;
        return Ok(Some(validator_index));
    }

    let deposit_data = DepositData {
        pubkey: deposit.pubkey,
        withdrawal_credentials: deposit.withdrawal_credentials,
        amount: deposit.amount,
        signature: deposit.signature.clone(),
    };
    if is_valid_deposit_signature(&deposit_data, spec).is_ok() {
        let validator_index = state.add_validator_to_registry(
            deposit_data.pubkey,
            deposit_data.withdrawal_credentials,
            deposit_data.amount,
            spec,
        )?;
        return Ok(Some(validator_index));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        epoch_cache::initialize_epoch_cache,
        per_block_processing::pq_das::process_builder_deposit_request_pq_das,
        per_slot_processing,
    };
    use bls::Keypair;
    use tree_hash::TreeHash;
    use types::{
        Address, BuilderDepositRequest, Deposit, DepositData, Epoch, ForkName, MinimalEthSpec,
        ParticipationFlags,
        consts::altair::{
            TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
            WEIGHT_DENOMINATOR,
        },
        consts::gloas::PAYLOAD_BUILDER_VERSION,
        test_utils::generate_deterministic_keypairs,
        xmss_deposit_pubkey,
    };
    use xmss::XmssPublicKey;

    type E = MinimalEthSpec;
    const ETH: u64 = 1_000_000_000;

    fn make_state(num_validators: usize, fork_epoch: u64) -> (BeaconState<E>, Vec<Keypair>, ChainSpec) {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_das_fork_epoch = Some(Epoch::new(fork_epoch));
        let keypairs = generate_deterministic_keypairs(num_validators);
        let mut deposit_tree =
            crate::common::DepositDataTree::create(&[], 0, types::DEPOSIT_TREE_DEPTH);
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
        let mut state = crate::genesis::initialize_beacon_state_from_eth1::<E>(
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
                crate::GloasVerificationContext::FullVerification,
                &spec,
            )
            .unwrap();
        }
        state.build_caches(&spec).unwrap();
        initialize_epoch_cache(&mut state, &spec).unwrap();
        (state, keypairs, spec)
    }

    #[test]
    fn direct_pq_native_deposits_and_eip8365_rejection() {
        let (mut state, _, spec) = make_state(16, 1);
        let xmss_pk = XmssPublicKey::from([0x42; 40]);
        let deposit_pk = xmss_deposit_pubkey(&xmss_pk);
        let mut sig_bytes = [0u8; 96];
        sig_bytes[..40].fill(0x77);
        let mut eth1_creds = [0u8; 32];
        eth1_creds[0] = 0x01;
        eth1_creds[31] = 99;

        // 0x00 BLS-credential new validator rejected (EIP-8365).
        let bls_cred_dep = PendingDeposit {
            pubkey: deposit_pk,
            withdrawal_credentials: Hash256::ZERO,
            amount: 32 * ETH,
            signature: bls::SignatureBytes::deserialize(&sig_bytes).unwrap(),
            slot: Slot::new(0),
        };
        assert_eq!(apply_pending_deposit_pq_das(&mut state, &bls_cred_dep, &spec).unwrap(), None);
        assert_eq!(state.validators().len(), 16);

        // Zero vrf_root rejected.
        let zero_vrf_dep = PendingDeposit {
            withdrawal_credentials: Hash256::from(eth1_creds),
            signature: bls::SignatureBytes::empty(),
            ..bls_cred_dep.clone()
        };
        assert_eq!(apply_pending_deposit_pq_das(&mut state, &zero_vrf_dep, &spec).unwrap(), None);
        assert_eq!(state.validators().len(), 16);

        // Valid direct PQ-native deposit registers immediately PQ-active and extends bitlists.
        let valid_dep = PendingDeposit {
            withdrawal_credentials: Hash256::from(eth1_creds),
            ..bls_cred_dep.clone()
        };
        assert_eq!(apply_pending_deposit_pq_das(&mut state, &valid_dep, &spec).unwrap(), Some(16));
        let v = state.get_validator(16).unwrap();
        assert_eq!(v.pq_pubkey, Bytes40::from([0x42; 40]));
        assert_eq!(v.vrf_root, VrfRoot::repeat_byte(0x77));
        assert_eq!(v.pq_activation_epoch, Some(Epoch::new(0)));
        let BeaconState::PqDas(pq) = &state else {
            unreachable!()
        };
        assert_eq!(pq.previous_round_target_votes.len(), 17);
        assert_eq!(pq.current_round_target_votes.len(), 17);
        assert_eq!(pq.current_round_target_votes.get(16), Ok(false));

        // Direct PQ-native builder deposit registers immediately PQ-active; duplicate rejected.
        let mut b_creds = [0u8; 32];
        b_creds[0] = spec.builder_withdrawal_prefix_byte;
        b_creds[31] = 88;
        let b_req = BuilderDepositRequest {
            pubkey: deposit_pk,
            withdrawal_credentials: Hash256::from(b_creds),
            amount: 50 * ETH,
            signature: bls::SignatureBytes::empty(),
        };
        process_builder_deposit_request_pq_das(&mut state, &b_req, &spec).unwrap();
        assert_eq!(state.builders().unwrap().len(), 1);
        let b = state.get_builder(0).unwrap();
        assert_eq!(b.version, PAYLOAD_BUILDER_VERSION);
        assert_eq!(b.pq_pubkey, Bytes40::from([0x42; 40]));
        assert_eq!(b.pq_activation_epoch, Some(Epoch::new(0)));

        // Duplicate xmss_pubkey under a different pubkey (not matching) — test same key top-up.
        process_builder_deposit_request_pq_das(&mut state, &b_req, &spec).unwrap();
        assert_eq!(state.get_builder(0).unwrap().balance, 100 * ETH);
    }

    #[test]
    fn cumulative_ffg_rounds_finalization_timeout_and_inactivity_leak() {
        // S = 2 (64 minimal validators) -> timeout = 3 * 2 = 6 epochs.
        let (mut state, _, spec) = make_state(64, 1);
        assert_eq!(state.get_max_ffg_round_epochs(&spec).unwrap(), 6);
        assert!(!state.is_in_inactivity_leak(Epoch::new(0), &spec).unwrap());

        // Under 2/3 votes after epoch 1 -> round stays open!
        if let BeaconState::PqDas(pq) = &mut state {
            pq.current_round_target_root = Hash256::repeat_byte(0x11);
            for i in 0..30 {
                pq.current_round_target_votes.set(i, true).unwrap();
            }
        }
        process_justification_and_finalization(&mut state, &spec).unwrap();
        let BeaconState::PqDas(pq) = &state else {
            unreachable!()
        };
        assert_eq!(pq.current_ffg_round, 1);
        assert_eq!(pq.current_justified_round, 0);

        // Reaching >= 2/3 cumulatively (43/64 > 2/3) closes & justifies round 1 early.
        if let BeaconState::PqDas(pq) = &mut state {
            for i in 30..43 {
                pq.current_round_target_votes.set(i, true).unwrap();
            }
        }
        process_justification_and_finalization(&mut state, &spec).unwrap();
        let BeaconState::PqDas(pq) = &state else {
            unreachable!()
        };
        assert_eq!(pq.current_ffg_round, 2);
        assert_eq!(pq.current_justified_round, 1);
        assert_eq!(pq.current_justified_checkpoint.epoch, Epoch::new(1));
        assert_eq!(pq.finalized_round, 0);

        // Round 2 reaches supermajority -> justifies round 2 and finalizes round 1!
        *state.slot_mut() = Epoch::new(2).start_slot(E::slots_per_epoch());
        state.build_caches(&spec).unwrap();
        state.force_build_total_active_balance_cache(&spec).unwrap();
        if let BeaconState::PqDas(pq) = &mut state {
            pq.current_round_target_root = Hash256::repeat_byte(0x22);
            for i in 0..43 {
                pq.current_round_target_votes.set(i, true).unwrap();
            }
        }
        process_justification_and_finalization(&mut state, &spec).unwrap();
        let BeaconState::PqDas(pq) = &state else {
            unreachable!()
        };
        assert_eq!(pq.current_ffg_round, 3);
        assert_eq!(pq.current_justified_round, 2);
        assert_eq!(pq.finalized_round, 1);
        assert_eq!(pq.finalized_checkpoint.epoch, Epoch::new(1));

        // Timeout closes round after 6 epochs with 0 votes.
        *state.slot_mut() = Epoch::new(8).start_slot(E::slots_per_epoch());
        state.build_caches(&spec).unwrap();
        state.force_build_total_active_balance_cache(&spec).unwrap();
        process_justification_and_finalization(&mut state, &spec).unwrap();
        let BeaconState::PqDas(pq) = &state else {
            unreachable!()
        };
        assert_eq!(pq.current_ffg_round, 4);
        assert_eq!(pq.current_justified_round, 2);

        // Inactivity leak triggers strictly when (current_ffg_round - 1 - finalized_round) > 4.
        if let BeaconState::PqDas(pq) = &mut state {
            pq.finalized_round = 1;
            pq.current_ffg_round = 6; // 6 - 1 - 1 = 4 -> false
        }
        assert!(!state.is_in_inactivity_leak(Epoch::new(7), &spec).unwrap());
        if let BeaconState::PqDas(pq) = &mut state {
            pq.current_ffg_round = 7; // 7 - 1 - 1 = 5 -> true
        }
        assert!(state.is_in_inactivity_leak(Epoch::new(7), &spec).unwrap());

        // S = 1 (<= 32 minimal validators) -> timeout == 1 epoch.
        let (small_state, _, small_spec) = make_state(32, 1);
        assert_eq!(small_state.get_max_ffg_round_epochs(&small_spec).unwrap(), 1);
    }

    #[test]
    fn audited_only_rewards_penalties_bls_eb_haircut_and_builder_payments() {
        let (mut state, _, spec) = make_state(64, 1);
        // Linear 100% -> 60% schedule checks (minimal duration = 16 epochs).
        assert_eq!(spec.get_bls_effective_balance_factor_bps(Epoch::new(0)), 10_000);
        assert_eq!(spec.get_bls_effective_balance_factor_bps(Epoch::new(1)), 10_000);
        assert_eq!(spec.get_bls_effective_balance_factor_bps(Epoch::new(9)), 8_000);
        assert_eq!(spec.get_bls_effective_balance_factor_bps(Epoch::new(17)), 6_000);
        assert_eq!(spec.get_bls_effective_balance_factor_bps(Epoch::new(100)), 6_000);

        let mut unscheduled = spec.clone();
        unscheduled.pq_das_fork_epoch = Some(spec.far_future_epoch);
        assert_eq!(unscheduled.get_bls_effective_balance_factor_bps(Epoch::new(0)), 10_000);

        let mut instant = spec.clone();
        instant.bls_haircut_duration_epochs = 0;
        assert_eq!(instant.get_bls_effective_balance_factor_bps(Epoch::new(1)), 10_000);
        assert_eq!(instant.get_bls_effective_balance_factor_bps(Epoch::new(2)), 6_000);

        // Ramp verification via single_pass effective_balance updates:
        // validator 0 = PQ (stays 32 ETH), validator 32 = BLS (drops to 19 ETH),
        // validator 33 = BLS 32.05 ETH (tests 1-ETH Day 1-2 reset trap).
        for i in 0..32 {
            state.get_validator_mut(i).unwrap().pq_activation_epoch = Some(Epoch::new(0));
        }
        *state.balances_mut().get_mut(33).unwrap() = 32 * ETH + ETH / 20;
        for ep in 1..=16 {
            *state.slot_mut() = Epoch::new(ep).start_slot(E::slots_per_epoch());
            state.build_caches(&spec).unwrap();
            crate::per_epoch_processing::effective_balance_updates::process_effective_balance_updates_slow(
                &mut state, &spec,
            )
            .unwrap();
        }
        assert_eq!(state.get_effective_balance(0).unwrap(), 32 * ETH);
        assert_eq!(state.get_effective_balance(32).unwrap(), 19 * ETH);
        assert_eq!(state.get_effective_balance(33).unwrap(), 19 * ETH);
        // Healthy 32 ETH BLS validator stays active (unmodified registry updates).
        assert_eq!(state.get_validator(32).unwrap().exit_epoch, spec.far_future_epoch);

        // Instant reset on pq_activation_epoch: both 19 -> 32 ETH and 1-ETH trap (31 -> 32 ETH).
        let reset_epoch = state.next_epoch().unwrap();
        state.get_validator_mut(32).unwrap().pq_activation_epoch = Some(reset_epoch);
        *state.balances_mut().get_mut(33).unwrap() = 32 * ETH + ETH / 20;
        state.get_validator_mut(33).unwrap().effective_balance = 31 * ETH;
        state.get_validator_mut(33).unwrap().pq_activation_epoch = Some(reset_epoch);
        // Post-fork unactivated 32 ETH legacy BLS deposit gets 19 ETH EB (< 32 ETH).
        let mut dep_v = state.get_validator(34).unwrap().clone();
        dep_v.activation_eligibility_epoch = spec.far_future_epoch;
        dep_v.activation_epoch = spec.far_future_epoch;
        dep_v.effective_balance = 32 * ETH;
        dep_v.pq_activation_epoch = None;
        *state.get_validator_mut(34).unwrap() = dep_v;
        *state.balances_mut().get_mut(34).unwrap() = 32 * ETH;

        crate::per_epoch_processing::effective_balance_updates::process_effective_balance_updates_slow(
            &mut state, &spec,
        )
        .unwrap();
        assert_eq!(state.get_effective_balance(32).unwrap(), 32 * ETH);
        assert_eq!(state.get_effective_balance(33).unwrap(), 32 * ETH);
        assert_eq!(state.get_effective_balance(34).unwrap(), 19 * ETH);
        assert!(!state.get_validator(34).unwrap().is_eligible_for_activation_queue(&spec, ForkName::PqDas));

        // Reset fresh state for rewards/penalties/builder tests at the 60% floor (32 vs 19 ETH).
        let (mut state, _, spec) = make_state(64, 1);
        for i in 0..32 {
            state.get_validator_mut(i).unwrap().pq_activation_epoch = Some(Epoch::new(0));
        }
        for i in 32..64 {
            state.get_validator_mut(i).unwrap().effective_balance = 19 * ETH;
        }
        *state.slot_mut() = Epoch::new(2).start_slot(E::slots_per_epoch());
        state.build_caches(&spec).unwrap();
        initialize_epoch_cache(&mut state, &spec).unwrap();

        let audited_slot = Epoch::new(1).start_slot(E::slots_per_epoch());
        let committee = state.get_beacon_committee(audited_slot, 0).unwrap().committee.to_vec();
        let committee_count = state.get_committee_count_at_slot(audited_slot).unwrap();
        assert_eq!(committee_count, 2);

        let pq_good = *committee.iter().find(|&&i| i < 32).unwrap();
        let bls_good = *committee.iter().find(|&&i| i >= 32).unwrap();
        let pq_absent = *committee.iter().find(|&&i| i < 32 && i != pq_good).unwrap();
        let unaudited = (0..64).find(|i| !committee.contains(i)).unwrap();
        let slashed_unaudited = (0..64)
            .find(|i| !committee.contains(i) && *i != unaudited)
            .unwrap();
        state.get_validator_mut(slashed_unaudited).unwrap().slashed = true;
        state.get_validator_mut(slashed_unaudited).unwrap().withdrawable_epoch = Epoch::new(100);

        if let BeaconState::PqDas(pq) = &mut state {
            pq.audited_slots[0] = AuditedSlot {
                slot: audited_slot,
                committee_index: 0,
                committee_count,
                audited: true,
            };
            let mut full_flags = ParticipationFlags::default();
            full_flags.add_flag(TIMELY_SOURCE_FLAG_INDEX).unwrap();
            full_flags.add_flag(TIMELY_TARGET_FLAG_INDEX).unwrap();
            full_flags.add_flag(TIMELY_HEAD_FLAG_INDEX).unwrap();
            for &idx in &committee {
                if idx != pq_absent {
                    *pq.previous_epoch_participation.get_mut(idx).unwrap() = full_flags;
                }
            }
        }

        let (rewards, penalties) = get_flag_index_deltas(&state, TIMELY_TARGET_FLAG_INDEX, &spec).unwrap();
        assert_eq!(rewards[unaudited], 0);
        assert_eq!(penalties[unaudited], 0);
        let ratio = rewards[pq_good] as f64 / rewards[bls_good] as f64;
        assert!((1.65..=1.72).contains(&ratio), "unexpected PQ/BLS reward ratio: {ratio}");
        let base_absent = state.get_base_reward(pq_absent).unwrap();
        assert_eq!(
            penalties[pq_absent],
            base_absent * PARTICIPATION_FLAG_WEIGHTS_PQ_DAS[TIMELY_TARGET_FLAG_INDEX] * committee_count
                / WEIGHT_DENOMINATOR
        );
        let base_slashed = state.get_base_reward(slashed_unaudited).unwrap();
        assert_eq!(
            penalties[slashed_unaudited],
            base_slashed * PARTICIPATION_FLAG_WEIGHTS_PQ_DAS[TIMELY_TARGET_FLAG_INDEX]
                / WEIGHT_DENOMINATOR
        );

        // Inactivity updates affect ONLY audited validators.
        if let BeaconState::PqDas(pq) = &mut state {
            pq.finalized_round = 1;
            pq.current_ffg_round = 7; // in leak
        }
        process_inactivity_updates(&mut state, &spec).unwrap();
        assert_eq!(state.get_inactivity_score(unaudited).unwrap(), 0);
        assert_eq!(state.get_inactivity_score(pq_absent).unwrap(), spec.inactivity_score_bias);

        // Builder pending payments: 60% of audited committee balance settles.
        let committee_balance: u64 = committee
            .iter()
            .map(|&idx| state.get_effective_balance(idx).unwrap())
            .sum();
        let quorum = committee_balance * spec.builder_payment_threshold_numerator
            / spec.builder_payment_threshold_denominator;
        *state.builder_pending_payments_mut().unwrap().get_mut(0).unwrap() =
            BuilderPendingPayment {
                weight: quorum,
                withdrawal: types::BuilderPendingWithdrawal {
                    fee_recipient: Address::repeat_byte(0xab),
                    amount: 7 * ETH,
                    builder_index: 0,
                },
                proposer_index: 0,
            };
        process_builder_pending_payments(&mut state, &spec).unwrap();
        assert_eq!(state.builder_pending_withdrawals().unwrap().len(), 1);
        assert_eq!(state.builder_pending_withdrawals().unwrap().get(0).unwrap().amount, 7 * ETH);
    }
}
