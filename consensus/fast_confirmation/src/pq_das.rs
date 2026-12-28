//! Supernode Fast Confirmation Rule (FCR) for PQ-DAS (`pq_das`), matching
//! `specs/_features/pq_das/fast-confirmation.md`.
//!
//! Runs alongside canonical `ForkChoice` / `ProtoArray` without mutating canonical
//! `latest_messages`, providing 12-second unsampled 128-subnet confirmation, continuous
//! confirmation across multi-epoch FFG rounds, and automatic 3-clause `AttesterSlashingPqDas`
//! generation.

use proto_array::core::ProtoArray;
use proto_array::{LatestMessage, ParentPayloadStatus, PayloadStatus};
use safe_arith::{ArithError, SafeArith};
use state_processing::per_block_processing::pq_das::{
    is_slashable_attestation_data_pq_das, verify_validator_signature_pq_das,
};
use state_processing::per_epoch_processing::pq_das::is_supernode_ffg_confirmed;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use types::{
    AttestationData, AttesterSlashingPqDas, BeaconState, BeaconStateError, ChainSpec, Checkpoint,
    CommitteeCache, ConsensusSignature, ConsensusSignatures, Domain, Epoch, EthSpec,
    ExecutionBlockHash, Hash256, IndexedAttestationPqDas, RelativeEpoch, SignedRoot,
    SingleAttestationPqDas, Slot,
    consts::pq_das::{SUPERNODE_SAMPLING_MARGIN_BPS, SUPERNODE_SAMPLING_MARGIN_SCALE},
};

/// Default maximum Byzantine stake percentage assumed by supernode FCR.
pub const DEFAULT_BYZANTINE_THRESHOLD: u64 = 25;

#[derive(Debug)]
pub enum SupernodeFcrError {
    PqDasNotScheduled,
    PreForkAttestation {
        att_epoch: Epoch,
        target_epoch: Epoch,
        fork_epoch: Epoch,
    },
    InvalidTargetEpoch {
        target_epoch: Epoch,
        att_epoch: Epoch,
    },
    FutureAttestationSlot {
        att_slot: Slot,
        current_slot: Slot,
    },
    UnknownBlock(Hash256),
    UnknownTargetRoot(Hash256),
    AttestsToFutureBlock {
        block_slot: Slot,
        att_slot: Slot,
    },
    InvalidAttestationIndex(u64),
    InvalidSameSlotIndex(Slot),
    PayloadNotVerified(Hash256),
    TargetRootMismatch {
        expected: Hash256,
        got: Hash256,
    },
    AttestationStateEpochMismatch {
        expected: Epoch,
        got: Epoch,
    },
    InvalidCommitteeIndex {
        committee_index: u64,
        committees_per_slot: u64,
    },
    AttesterNotInCommittee {
        attester_index: u64,
        committee_index: u64,
        slot: Slot,
    },
    InvalidSignature {
        attester_index: u64,
    },
    BeaconStateError(BeaconStateError),
    ProtoArrayError(proto_array::Error),
    SszTypesError(ssz_types::Error),
    ArithError(ArithError),
    ParentNotFound(Hash256),
    SupportDiscountExceedsMaximumSupport {
        support_discount: u64,
        maximum_support: u64,
    },
}

impl From<BeaconStateError> for SupernodeFcrError {
    fn from(e: BeaconStateError) -> Self {
        Self::BeaconStateError(e)
    }
}

impl From<proto_array::Error> for SupernodeFcrError {
    fn from(e: proto_array::Error) -> Self {
        Self::ProtoArrayError(e)
    }
}

impl From<ssz_types::Error> for SupernodeFcrError {
    fn from(e: ssz_types::Error) -> Self {
        Self::SszTypesError(e)
    }
}

impl From<ArithError> for SupernodeFcrError {
    fn from(e: ArithError) -> Self {
        Self::ArithError(e)
    }
}

type EvidenceEntry = (AttestationData, ConsensusSignature);

/// Supernode Fast Confirmation Rule state running alongside canonical fork choice.
#[derive(Debug, Clone)]
pub struct SupernodeFastConfirmationStore {
    pub confirmed_root: Hash256,
    pub gossip_latest_messages: HashMap<u64, LatestMessage>,
    pub gossip_equivocating_indices: BTreeSet<u64>,
    pub epoch_evidence: HashMap<(Epoch, u64), EvidenceEntry>,
    pub round_evidence: HashMap<u64, BTreeMap<Epoch, EvidenceEntry>>,
    pub supernode_target_votes: HashMap<Checkpoint, BTreeSet<u64>>,
    pub supernode_justified_checkpoint: Checkpoint,
    pub previous_epoch_observed_justified_checkpoint: Checkpoint,
    pub current_epoch_observed_justified_checkpoint: Checkpoint,
    pub previous_epoch_greatest_justified_checkpoint: Checkpoint,
    pub previous_slot_head: Hash256,
    pub current_slot_head: Hash256,
    pub byzantine_threshold: u64,
    pub proposer_score_boost: u64,
    last_update_slot: Option<Slot>,
}

impl SupernodeFastConfirmationStore {
    /// Spec: `get_supernode_fast_confirmation_store`.
    pub fn new(
        finalized_checkpoint: Checkpoint,
        justified_checkpoint: Checkpoint,
        canonical_equivocating_indices: &BTreeSet<u64>,
        byzantine_threshold: u64,
        proposer_score_boost: u64,
    ) -> Self {
        Self {
            confirmed_root: finalized_checkpoint.root,
            gossip_latest_messages: HashMap::new(),
            gossip_equivocating_indices: canonical_equivocating_indices.clone(),
            epoch_evidence: HashMap::new(),
            round_evidence: HashMap::new(),
            supernode_target_votes: HashMap::new(),
            supernode_justified_checkpoint: justified_checkpoint,
            previous_epoch_observed_justified_checkpoint: finalized_checkpoint,
            current_epoch_observed_justified_checkpoint: finalized_checkpoint,
            previous_epoch_greatest_justified_checkpoint: justified_checkpoint,
            previous_slot_head: finalized_checkpoint.root,
            current_slot_head: finalized_checkpoint.root,
            byzantine_threshold: byzantine_threshold.min(DEFAULT_BYZANTINE_THRESHOLD),
            proposer_score_boost,
            last_update_slot: None,
        }
    }

    /// Spec: `prune_supernode_evidence` (defaults: `retain_epochs = 2`, `retain_rounds = 4`).
    pub fn prune_supernode_evidence(
        &mut self,
        current_epoch: Epoch,
        retain_epochs: u64,
        retain_rounds: usize,
    ) {
        let min_epoch = current_epoch.saturating_sub(retain_epochs);
        self.epoch_evidence.retain(|(epoch, _), _| *epoch >= min_epoch);

        for per_validator in self.round_evidence.values_mut() {
            while per_validator.len() > retain_rounds {
                if let Some(oldest_epoch) = per_validator.keys().next().copied() {
                    per_validator.remove(&oldest_epoch);
                } else {
                    break;
                }
            }
        }
        self.round_evidence.retain(|_, map| !map.is_empty());
    }

    /// Return the checkpoint whose state must be supplied as `att_state` to
    /// [`Self::on_supernode_single_attestation`].
    pub fn required_attestation_checkpoint<E: EthSpec>(
        single_attestation: &SingleAttestationPqDas,
        proto_array: &ProtoArray,
    ) -> Result<Checkpoint, SupernodeFcrError> {
        let data = &single_attestation.data;
        if proto_array.get_block(data.beacon_block_root).is_none() {
            return Err(SupernodeFcrError::UnknownBlock(data.beacon_block_root));
        }
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        let att_root = get_checkpoint_block_root::<E>(proto_array, data.beacon_block_root, att_epoch)
            .ok_or(SupernodeFcrError::UnknownBlock(data.beacon_block_root))?;
        Ok(Checkpoint {
            epoch: att_epoch,
            root: att_root,
        })
    }

    /// Spec: `get_supernode_equivocating_indices`.
    pub fn get_supernode_equivocating_indices(
        &self,
        canonical_equivocating_indices: &BTreeSet<u64>,
    ) -> BTreeSet<u64> {
        canonical_equivocating_indices
            .union(&self.gossip_equivocating_indices)
            .copied()
            .collect()
    }

    /// Spec: `on_supernode_single_attestation`.
    ///
    /// Ingests a verified unsampled `SingleAttestationPqDas` from any of the 128 subnets without
    /// mutating canonical `ProtoArray` votes. Returns `Ok(Some(slashing))` immediately if the
    /// message conflicts with prior evidence under the 3-clause PQ-DAS slashing rule.
    #[allow(clippy::too_many_arguments)]
    pub fn on_supernode_single_attestation<E: EthSpec>(
        &mut self,
        single_attestation: &SingleAttestationPqDas,
        current_slot: Slot,
        proto_array: &ProtoArray,
        canonical_equivocating_indices: &BTreeSet<u64>,
        att_state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<Option<AttesterSlashingPqDas<E>>, SupernodeFcrError> {
        let data = &single_attestation.data;
        let attester_index = single_attestation.attester_index;
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        let fork_epoch = spec
            .pq_das_fork_epoch
            .ok_or(SupernodeFcrError::PqDasNotScheduled)?;

        if att_epoch < fork_epoch || data.target.epoch < fork_epoch {
            return Err(SupernodeFcrError::PreForkAttestation {
                att_epoch,
                target_epoch: data.target.epoch,
                fork_epoch,
            });
        }
        if data.target.epoch > att_epoch {
            return Err(SupernodeFcrError::InvalidTargetEpoch {
                target_epoch: data.target.epoch,
                att_epoch,
            });
        }
        if data.slot > current_slot {
            return Err(SupernodeFcrError::FutureAttestationSlot {
                att_slot: data.slot,
                current_slot,
            });
        }

        let block = proto_array
            .get_block(data.beacon_block_root)
            .ok_or(SupernodeFcrError::UnknownBlock(data.beacon_block_root))?;
        if proto_array.get_block(data.target.root).is_none() {
            return Err(SupernodeFcrError::UnknownTargetRoot(data.target.root));
        }
        let block_slot = block.slot();
        if block_slot > data.slot {
            return Err(SupernodeFcrError::AttestsToFutureBlock {
                block_slot,
                att_slot: data.slot,
            });
        }

        if data.index > 1 {
            return Err(SupernodeFcrError::InvalidAttestationIndex(data.index));
        }
        if block_slot == data.slot && data.index != 0 {
            return Err(SupernodeFcrError::InvalidSameSlotIndex(block_slot));
        }
        if data.index == 1 && !block.payload_received().unwrap_or(false) {
            return Err(SupernodeFcrError::PayloadNotVerified(data.beacon_block_root));
        }

        let expected_target =
            get_checkpoint_block_root::<E>(proto_array, data.beacon_block_root, data.target.epoch)
                .ok_or(SupernodeFcrError::UnknownTargetRoot(data.target.root))?;
        if data.target.root != expected_target {
            return Err(SupernodeFcrError::TargetRootMismatch {
                expected: expected_target,
                got: data.target.root,
            });
        }

        if att_state.current_epoch() != att_epoch {
            return Err(SupernodeFcrError::AttestationStateEpochMismatch {
                expected: att_epoch,
                got: att_state.current_epoch(),
            });
        }

        let cache = committee_cache_for_epoch(att_state, att_epoch, spec)?;
        let committees_per_slot = cache.committees_per_slot();
        if single_attestation.committee_index >= committees_per_slot {
            return Err(SupernodeFcrError::InvalidCommitteeIndex {
                committee_index: single_attestation.committee_index,
                committees_per_slot,
            });
        }

        let committee = cache
            .get_beacon_committee(data.slot, single_attestation.committee_index)
            .ok_or(SupernodeFcrError::InvalidCommitteeIndex {
                committee_index: single_attestation.committee_index,
                committees_per_slot,
            })?;
        if !committee.committee.contains(&(attester_index as usize)) {
            return Err(SupernodeFcrError::AttesterNotInCommittee {
                attester_index,
                committee_index: single_attestation.committee_index,
                slot: data.slot,
            });
        }

        let domain = spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &att_state.fork(),
            att_state.genesis_validators_root(),
        );
        let signing_root = data.signing_root(domain);
        if !verify_validator_signature_pq_das(
            att_state,
            attester_index as usize,
            att_epoch,
            signing_root,
            &single_attestation.signature,
        )? {
            return Err(SupernodeFcrError::InvalidSignature { attester_index });
        }

        // 1. Check same-epoch equivocation evidence.
        let epoch_key = (att_epoch, attester_index);
        if let Some((prev_data, prev_sig)) = self.epoch_evidence.get(&epoch_key)
            && is_slashable_attestation_data_pq_das::<E>(prev_data, data)
        {
            self.gossip_equivocating_indices.insert(attester_index);
            return build_single_attester_slashing::<E>(
                attester_index,
                prev_data.clone(),
                prev_sig.clone(),
                data.clone(),
                single_attestation.signature.clone(),
            )
            .map(Some);
        }

        // 2. Check FFG double-vote and surround-vote evidence across stored rounds.
        if let Some(validator_rounds) = self.round_evidence.get(&attester_index) {
            for (prev_data, prev_sig) in validator_rounds.values() {
                if is_slashable_attestation_data_pq_das::<E>(prev_data, data)
                    || is_slashable_attestation_data_pq_das::<E>(data, prev_data)
                {
                    self.gossip_equivocating_indices.insert(attester_index);
                    return build_single_attester_slashing::<E>(
                        attester_index,
                        prev_data.clone(),
                        prev_sig.clone(),
                        data.clone(),
                        single_attestation.signature.clone(),
                    )
                    .map(Some);
                }
            }
        }

        // Store first-seen evidence for this epoch and FFG target epoch.
        self.epoch_evidence
            .entry(epoch_key)
            .or_insert_with(|| (data.clone(), single_attestation.signature.clone()));
        self.round_evidence
            .entry(attester_index)
            .or_default()
            .entry(data.target.epoch)
            .or_insert_with(|| (data.clone(), single_attestation.signature.clone()));

        // Skip vote weight updates if validator is already equivocating.
        let equivocators = self.get_supernode_equivocating_indices(canonical_equivocating_indices);
        if equivocators.contains(&attester_index) {
            return Ok(None);
        }

        // Update unsampled LMD-GHOST latest message.
        let should_update = self
            .gossip_latest_messages
            .get(&attester_index)
            .is_none_or(|existing| data.slot > existing.slot);
        if should_update {
            self.gossip_latest_messages.insert(
                attester_index,
                LatestMessage {
                    slot: data.slot,
                    root: data.beacon_block_root,
                    payload_present: data.index == 1,
                },
            );
        }

        // Record verified off-chain FFG target vote if source matches canonical justified checkpoint.
        if data.source == att_state.current_justified_checkpoint() {
            let voters = self.supernode_target_votes.entry(data.target).or_default();
            voters.insert(attester_index);
            if data.target.epoch > self.supernode_justified_checkpoint.epoch {
                let clean_voters = voters
                    .iter()
                    .copied()
                    .filter(|idx| !equivocators.contains(idx));
                if is_supernode_ffg_confirmed(att_state, clean_voters, spec)? {
                    self.supernode_justified_checkpoint = data.target;
                }
            }
        }

        Ok(None)
    }

    /// Spec: `get_supernode_attestation_score`.
    pub fn get_supernode_attestation_score<E: EthSpec>(
        &self,
        block_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        balance_source: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
    ) -> u64 {
        let equivocators = self.get_supernode_equivocating_indices(canonical_equivocating_indices);
        let balance_epoch = balance_source.current_epoch();
        let mut score = 0u64;
        for (index, validator) in balance_source.validators().iter().enumerate() {
            let idx = index as u64;
            if !validator.is_active_at(balance_epoch)
                || validator.slashed
                || equivocators.contains(&idx)
            {
                continue;
            }
            let Some(message) = self.gossip_latest_messages.get(&idx) else {
                continue;
            };
            if message.slot < current_slot && proto_array.is_descendant(block_root, message.root) {
                score = score.saturating_add(validator.effective_balance);
            }
        }
        score
    }

    /// Spec: `get_supernode_node_support_between_slots`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_supernode_node_support_between_slots<E: EthSpec>(
        &self,
        balance_source: &BeaconState<E>,
        target_root: Hash256,
        target_slot: Slot,
        payload_statuses: &[PayloadStatus],
        start_slot: Slot,
        end_slot: Slot,
        current_slot: Slot,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        if start_slot > end_slot {
            return Ok(0);
        }
        let equivocators = self.get_supernode_equivocating_indices(canonical_equivocating_indices);
        let participants =
            collect_slot_committees::<E>(balance_source, start_slot, end_slot, spec)?;
        let balance_epoch = balance_source.current_epoch();
        let validators = balance_source.validators();

        let mut score = 0u64;
        for index in participants {
            let idx = index as u64;
            let Some(validator) = validators.get(index) else {
                continue;
            };
            if validator.slashed
                || !validator.is_active_at(balance_epoch)
                || equivocators.contains(&idx)
            {
                continue;
            }
            let Some(message) = self.gossip_latest_messages.get(&idx) else {
                continue;
            };
            if message.slot < current_slot
                && message.root == target_root
                && payload_statuses.contains(&PayloadStatus::from_vote(
                    message.slot,
                    message.payload_present,
                    target_slot,
                ))
            {
                score = score.saturating_add(validator.effective_balance);
            }
        }
        Ok(score)
    }

    /// Spec: `get_supernode_equivocation_score`.
    pub fn get_supernode_equivocation_score<E: EthSpec>(
        &self,
        balance_source: &BeaconState<E>,
        start_slot: Slot,
        end_slot: Slot,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        if start_slot > end_slot {
            return Ok(0);
        }
        let equivocators = self.get_supernode_equivocating_indices(canonical_equivocating_indices);
        let participants =
            collect_slot_committees::<E>(balance_source, start_slot, end_slot, spec)?;
        let balance_epoch = balance_source.current_epoch();
        let validators = balance_source.validators();

        let mut score = 0u64;
        for index in participants {
            if equivocators.contains(&(index as u64))
                && let Some(validator) = validators.get(index)
                && validator.is_active_at(balance_epoch)
            {
                score = score.saturating_add(validator.effective_balance);
            }
        }
        Ok(score)
    }

    /// Spec: `compute_supernode_adversarial_weight`.
    pub fn compute_supernode_adversarial_weight<E: EthSpec>(
        &self,
        balance_source: &BeaconState<E>,
        start_slot: Slot,
        end_slot: Slot,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let maximum_weight = compute_supernode_committee_weight_between_slots::<E>(
            balance_source,
            start_slot,
            end_slot,
            spec,
        )?;
        let max_adversarial_weight = maximum_weight
            .safe_div(100)?
            .safe_mul(self.byzantine_threshold)?;
        let equivocation_score = self.get_supernode_equivocation_score::<E>(
            balance_source,
            start_slot,
            end_slot,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(max_adversarial_weight.saturating_sub(equivocation_score))
    }

    /// Spec: `get_supernode_adversarial_weight`.
    pub fn get_supernode_adversarial_weight<E: EthSpec>(
        &self,
        balance_source: &BeaconState<E>,
        block_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let block = proto_array
            .get_block(block_root)
            .ok_or(SupernodeFcrError::UnknownBlock(block_root))?;
        let parent = proto_array
            .get_parent(block)
            .ok_or(SupernodeFcrError::ParentNotFound(block_root))?;
        let block_epoch = block.slot().epoch(E::slots_per_epoch());
        let parent_epoch = parent.slot().epoch(E::slots_per_epoch());
        let start_slot = if block_epoch > parent_epoch {
            block_epoch.start_slot(E::slots_per_epoch())
        } else {
            block.slot()
        };
        let end_slot = current_slot.safe_sub(1)?;
        self.compute_supernode_adversarial_weight::<E>(
            balance_source,
            start_slot,
            end_slot,
            canonical_equivocating_indices,
            spec,
        )
    }

    /// Spec: `compute_supernode_empty_slot_support_discount`.
    pub fn compute_supernode_empty_slot_support_discount<E: EthSpec>(
        &self,
        balance_source: &BeaconState<E>,
        block_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let block = proto_array
            .get_block(block_root)
            .ok_or(SupernodeFcrError::UnknownBlock(block_root))?;
        let parent = proto_array
            .get_parent(block)
            .ok_or(SupernodeFcrError::ParentNotFound(block_root))?;
        if parent.slot().safe_add(1)? >= block.slot() {
            return Ok(0);
        }

        let statuses: &[PayloadStatus] = match block.get_parent_payload_status() {
            ParentPayloadStatus::Full => &[PayloadStatus::Pending, PayloadStatus::Full],
            ParentPayloadStatus::Empty | ParentPayloadStatus::PreGloas => {
                &[PayloadStatus::Pending, PayloadStatus::Empty]
            }
        };
        let start_slot = parent.slot().safe_add(1)?;
        let end_slot = block.slot().safe_sub(1)?;
        let parent_support = self.get_supernode_node_support_between_slots::<E>(
            balance_source,
            parent.root(),
            parent.slot(),
            statuses,
            start_slot,
            end_slot,
            current_slot,
            canonical_equivocating_indices,
            spec,
        )?;
        let adversarial_weight = self.compute_supernode_adversarial_weight::<E>(
            balance_source,
            start_slot,
            end_slot,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(parent_support.saturating_sub(adversarial_weight))
    }

    /// Spec: `compute_supernode_safety_threshold`.
    pub fn compute_supernode_safety_threshold<E: EthSpec>(
        &self,
        block_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        balance_source: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let block = proto_array
            .get_block(block_root)
            .ok_or(SupernodeFcrError::UnknownBlock(block_root))?;
        let parent = proto_array
            .get_parent(block)
            .ok_or(SupernodeFcrError::ParentNotFound(block_root))?;

        let proposer_score =
            compute_supernode_proposer_score::<E>(balance_source, self.proposer_score_boost, spec)?;
        if current_slot == Slot::new(0)
            || parent.slot().safe_add(1)? > current_slot.safe_sub(1)?
        {
            return Ok(proposer_score / 2);
        }

        let start_slot = parent.slot().safe_add(1)?;
        let end_slot = current_slot.safe_sub(1)?;
        let maximum_support = compute_supernode_committee_weight_between_slots::<E>(
            balance_source,
            start_slot,
            end_slot,
            spec,
        )?;
        let support_discount = self.compute_supernode_empty_slot_support_discount::<E>(
            balance_source,
            block_root,
            current_slot,
            proto_array,
            canonical_equivocating_indices,
            spec,
        )?;
        let adversarial_weight = self.get_supernode_adversarial_weight::<E>(
            balance_source,
            block_root,
            current_slot,
            proto_array,
            canonical_equivocating_indices,
            spec,
        )?;
        let sampling_margin =
            compute_supernode_sampling_margin::<E>(balance_source, start_slot, end_slot, spec)?;

        if support_discount > maximum_support {
            return Err(SupernodeFcrError::SupportDiscountExceedsMaximumSupport {
                support_discount,
                maximum_support,
            });
        }

        let base_threshold = maximum_support
            .safe_add(proposer_score)?
            .safe_add(adversarial_weight.safe_mul(2)?)?
            .safe_sub(support_discount)?
            .safe_div(2)?;
        Ok(base_threshold.safe_add(sampling_margin)?)
    }

    /// Spec: `is_supernode_one_confirmed` (also refuses optimistic/invalid execution branches).
    pub fn is_supernode_one_confirmed<E: EthSpec>(
        &self,
        block_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        balance_source: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<bool, SupernodeFcrError> {
        if proto_array
            .inherited_execution_status(block_root)?
            .is_optimistic_or_invalid()
        {
            return Ok(false);
        }
        let support = self.get_supernode_attestation_score::<E>(
            block_root,
            current_slot,
            proto_array,
            balance_source,
            canonical_equivocating_indices,
        );
        let safety_threshold = self.compute_supernode_safety_threshold::<E>(
            block_root,
            current_slot,
            proto_array,
            balance_source,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(support > safety_threshold)
    }

    /// Spec: `is_supernode_confirmed_chain_safe`.
    pub fn is_supernode_confirmed_chain_safe<E: EthSpec>(
        &self,
        confirmed_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        balance_source: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<bool, SupernodeFcrError> {
        let effective_justified = self.current_epoch_observed_justified_checkpoint;
        if get_checkpoint_for_block::<E>(proto_array, confirmed_root, effective_justified.epoch)
            != Some(effective_justified)
        {
            return Ok(false);
        }

        let current_epoch = current_slot.epoch(E::slots_per_epoch());
        let start_root_exclusive = if effective_justified.epoch.saturating_add(1u64) >= current_epoch {
            effective_justified.root
        } else {
            let prev_epoch_start_slot = current_epoch
                .saturating_sub(1u64)
                .start_slot(E::slots_per_epoch());
            let ancestor_at_prev_epoch_start =
                get_ancestor(proto_array, confirmed_root, prev_epoch_start_slot)?;
            let ancestor_epoch =
                get_block_epoch::<E>(proto_array, ancestor_at_prev_epoch_start)?;
            if ancestor_epoch.saturating_add(1u64) == current_epoch {
                let node = proto_array
                    .get_block(ancestor_at_prev_epoch_start)
                    .ok_or(SupernodeFcrError::UnknownBlock(ancestor_at_prev_epoch_start))?;
                proto_array
                    .get_parent(node)
                    .ok_or(SupernodeFcrError::ParentNotFound(ancestor_at_prev_epoch_start))?
                    .root()
            } else {
                ancestor_at_prev_epoch_start
            }
        };

        let chain_roots = get_ancestor_roots(proto_array, confirmed_root, start_root_exclusive)?;
        for root in chain_roots {
            if !self.is_supernode_one_confirmed::<E>(
                root,
                current_slot,
                proto_array,
                balance_source,
                canonical_equivocating_indices,
                spec,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Spec: `get_supernode_current_target_score`.
    pub fn get_supernode_current_target_score<E: EthSpec>(
        &self,
        head_root: Hash256,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let Some(target) = get_current_target::<E>(proto_array, head_root, pulled_up_head_state)?
        else {
            return Ok(0);
        };
        let Some(voters) = self.supernode_target_votes.get(&target) else {
            return Ok(0);
        };
        let equivocators = self.get_supernode_equivocating_indices(canonical_equivocating_indices);
        let epoch = pulled_up_head_state.current_epoch();
        let validators = pulled_up_head_state.validators();

        let mut active_sum = 0u64;
        let mut any = false;
        for &index in voters {
            if equivocators.contains(&index) {
                continue;
            }
            if let Some(validator) = validators.get(index as usize)
                && validator.is_active_at(epoch)
                && !validator.slashed
            {
                active_sum = active_sum.saturating_add(validator.effective_balance);
                any = true;
            }
        }
        if !any {
            Ok(0)
        } else {
            Ok(std::cmp::max(spec.effective_balance_increment, active_sum))
        }
    }

    /// Spec: `compute_supernode_honest_ffg_support`.
    pub fn compute_supernode_honest_ffg_support<E: EthSpec>(
        &self,
        head_root: Hash256,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<u64, SupernodeFcrError> {
        let current_epoch = current_slot.epoch(E::slots_per_epoch());
        let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
        let total_active_balance = total_active_balance_or_compute(pulled_up_head_state, spec)?;
        let ffg_support = self.get_supernode_current_target_score::<E>(
            head_root,
            proto_array,
            pulled_up_head_state,
            canonical_equivocating_indices,
            spec,
        )?;
        let round_start_slot = round_start_epoch.start_slot(E::slots_per_epoch());

        if current_epoch == round_start_epoch {
            let (ffg_weight_till_now, adversarial_weight) = if current_slot > round_start_slot {
                let end_slot = current_slot.safe_sub(1)?;
                (
                    compute_supernode_committee_weight_between_slots::<E>(
                        pulled_up_head_state,
                        round_start_slot,
                        end_slot,
                        spec,
                    )?,
                    self.compute_supernode_adversarial_weight::<E>(
                        pulled_up_head_state,
                        round_start_slot,
                        end_slot,
                        canonical_equivocating_indices,
                        spec,
                    )?,
                )
            } else {
                (0, 0)
            };
            let remaining_ffg_weight = total_active_balance.saturating_sub(ffg_weight_till_now);
            let remaining_honest_weight = remaining_ffg_weight
                .safe_div(100)?
                .safe_mul(100u64.safe_sub(self.byzantine_threshold)?)?;
            let min_honest_support = ffg_support.saturating_sub(adversarial_weight);
            Ok(min_honest_support.safe_add(remaining_honest_weight)?)
        } else {
            let full_epoch_end = round_start_slot
                .safe_add(E::slots_per_epoch())?
                .safe_sub(1)?;
            let adversarial_weight = self.compute_supernode_adversarial_weight::<E>(
                pulled_up_head_state,
                round_start_slot,
                full_epoch_end,
                canonical_equivocating_indices,
                spec,
            )?;
            Ok(ffg_support.saturating_sub(adversarial_weight))
        }
    }

    /// Spec: `will_supernode_no_conflicting_checkpoint_be_justified`.
    #[allow(clippy::too_many_arguments)]
    pub fn will_supernode_no_conflicting_checkpoint_be_justified<E: EthSpec>(
        &self,
        head_root: Hash256,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<bool, SupernodeFcrError> {
        let Some(target) = get_current_target::<E>(proto_array, head_root, pulled_up_head_state)?
        else {
            return Ok(false);
        };
        if target == unrealized_justified_checkpoint || target == self.supernode_justified_checkpoint
        {
            return Ok(true);
        }
        let total_active_balance = total_active_balance_or_compute(pulled_up_head_state, spec)?;
        let honest_ffg_support = self.compute_supernode_honest_ffg_support::<E>(
            head_root,
            current_slot,
            proto_array,
            pulled_up_head_state,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(u128::from(honest_ffg_support) * 3 > u128::from(total_active_balance))
    }

    /// Spec: `will_supernode_current_target_be_justified`.
    #[allow(clippy::too_many_arguments)]
    pub fn will_supernode_current_target_be_justified<E: EthSpec>(
        &self,
        head_root: Hash256,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<bool, SupernodeFcrError> {
        let Some(target) = get_current_target::<E>(proto_array, head_root, pulled_up_head_state)?
        else {
            return Ok(false);
        };
        if target == unrealized_justified_checkpoint || target == self.supernode_justified_checkpoint
        {
            return Ok(true);
        }
        let total_active_balance = total_active_balance_or_compute(pulled_up_head_state, spec)?;
        let honest_ffg_support = self.compute_supernode_honest_ffg_support::<E>(
            head_root,
            current_slot,
            proto_array,
            pulled_up_head_state,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(u128::from(honest_ffg_support) * 3 >= u128::from(total_active_balance) * 2)
    }

    /// Spec: `get_supernode_effective_justified_checkpoint`.
    pub fn get_supernode_effective_justified_checkpoint(
        &self,
        unrealized_justified_checkpoint: Checkpoint,
    ) -> Checkpoint {
        if self.supernode_justified_checkpoint.epoch > unrealized_justified_checkpoint.epoch {
            self.supernode_justified_checkpoint
        } else {
            unrealized_justified_checkpoint
        }
    }

    /// Spec: `update_supernode_fast_confirmation_variables` (guarded to rotate once per slot).
    pub fn update_supernode_fast_confirmation_variables<E: EthSpec>(
        &mut self,
        head_root: Hash256,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
    ) {
        if self.last_update_slot.is_some_and(|s| current_slot <= s) {
            return;
        }
        self.previous_slot_head = self.current_slot_head;
        self.current_slot_head = head_root;

        let effective_justified =
            self.get_supernode_effective_justified_checkpoint(unrealized_justified_checkpoint);
        if is_start_slot_at_epoch::<E>(current_slot) {
            self.previous_epoch_observed_justified_checkpoint =
                self.current_epoch_observed_justified_checkpoint;
            self.current_epoch_observed_justified_checkpoint =
                self.previous_epoch_greatest_justified_checkpoint;
        }
        if effective_justified.epoch > self.previous_epoch_greatest_justified_checkpoint.epoch {
            self.previous_epoch_greatest_justified_checkpoint = effective_justified;
        }
        self.last_update_slot = Some(current_slot);
    }

    /// Spec: `find_supernode_latest_confirmed_descendant`.
    #[allow(clippy::too_many_arguments)]
    pub fn find_supernode_latest_confirmed_descendant<E: EthSpec>(
        &self,
        latest_confirmed_root: Hash256,
        head_root: Hash256,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<Hash256, SupernodeFcrError> {
        let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
        let mut confirmed_root = latest_confirmed_root;
        let canonical_roots = get_ancestor_roots(proto_array, head_root, confirmed_root)?;
        if canonical_roots.is_empty() {
            return Ok(confirmed_root);
        }

        let is_epoch_start = is_start_slot_at_epoch::<E>(current_slot);
        if get_block_epoch::<E>(proto_array, confirmed_root)? < round_start_epoch
            && !(is_epoch_start
                || self.will_supernode_no_conflicting_checkpoint_be_justified::<E>(
                    head_root,
                    unrealized_justified_checkpoint,
                    current_slot,
                    proto_array,
                    pulled_up_head_state,
                    canonical_equivocating_indices,
                    spec,
                )?)
        {
            return Ok(confirmed_root);
        }

        let mut tentative_confirmed_root = confirmed_root;
        let mut checked_current_round_ffg = false;

        for block_root in canonical_roots {
            let block_epoch = get_block_epoch::<E>(proto_array, block_root)?;
            if block_epoch >= round_start_epoch && !checked_current_round_ffg {
                if !self.will_supernode_current_target_be_justified::<E>(
                    head_root,
                    unrealized_justified_checkpoint,
                    current_slot,
                    proto_array,
                    pulled_up_head_state,
                    canonical_equivocating_indices,
                    spec,
                )? {
                    break;
                }
                checked_current_round_ffg = true;
            }

            if !self.is_supernode_one_confirmed::<E>(
                block_root,
                current_slot,
                proto_array,
                pulled_up_head_state,
                canonical_equivocating_indices,
                spec,
            )? {
                break;
            }
            tentative_confirmed_root = block_root;
        }

        if tentative_confirmed_root != confirmed_root
            && (get_block_epoch::<E>(proto_array, tentative_confirmed_root)? >= round_start_epoch
                || is_epoch_start
                || self.will_supernode_no_conflicting_checkpoint_be_justified::<E>(
                    head_root,
                    unrealized_justified_checkpoint,
                    current_slot,
                    proto_array,
                    pulled_up_head_state,
                    canonical_equivocating_indices,
                    spec,
                )?)
        {
            confirmed_root = tentative_confirmed_root;
        }

        Ok(confirmed_root)
    }

    /// Spec: `get_supernode_latest_confirmed`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_supernode_latest_confirmed<E: EthSpec>(
        &self,
        head_root: Hash256,
        finalized_checkpoint: Checkpoint,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<Hash256, SupernodeFcrError> {
        let current_epoch = current_slot.epoch(E::slots_per_epoch());
        let mut confirmed_root = self.confirmed_root;
        let effective_justified =
            self.get_supernode_effective_justified_checkpoint(unrealized_justified_checkpoint);
        let is_epoch_start = is_start_slot_at_epoch::<E>(current_slot);

        let should_revert = match get_block_epoch::<E>(proto_array, confirmed_root) {
            Err(_) => true,
            Ok(confirmed_epoch) => {
                confirmed_epoch.saturating_add(1u64) < current_epoch
                    || !proto_array.is_descendant(confirmed_root, head_root)
                    || (is_epoch_start
                        && confirmed_root != finalized_checkpoint.root
                        && !self.is_supernode_confirmed_chain_safe::<E>(
                            confirmed_root,
                            current_slot,
                            proto_array,
                            pulled_up_head_state,
                            canonical_equivocating_indices,
                            spec,
                        )?)
            }
        };
        if should_revert {
            confirmed_root = finalized_checkpoint.root;
        }

        if is_epoch_start
            && proto_array.get_block(effective_justified.root).is_some()
            && proto_array.is_descendant(effective_justified.root, head_root)
        {
            let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
            if effective_justified.epoch.saturating_add(1u64) == current_epoch
                && get_block_slot(proto_array, confirmed_root)?
                    < get_block_slot(proto_array, effective_justified.root)?
            {
                confirmed_root = effective_justified.root;
            } else if current_epoch > Epoch::new(0)
                && get_block_epoch::<E>(proto_array, confirmed_root)?.saturating_add(1u64)
                    < current_epoch
                && effective_justified.epoch >= round_start_epoch
            {
                let prev_epoch_end_slot =
                    current_epoch.start_slot(E::slots_per_epoch()).safe_sub(1)?;
                let prev_epoch_head =
                    get_ancestor(proto_array, head_root, prev_epoch_end_slot)?;
                if get_block_epoch::<E>(proto_array, prev_epoch_head)?.saturating_add(1u64)
                    == current_epoch
                    && self.is_supernode_confirmed_chain_safe::<E>(
                        prev_epoch_head,
                        current_slot,
                        proto_array,
                        pulled_up_head_state,
                        canonical_equivocating_indices,
                        spec,
                    )?
                {
                    confirmed_root = prev_epoch_head;
                }
            }
        }

        if get_block_epoch::<E>(proto_array, confirmed_root)?.saturating_add(1u64) >= current_epoch {
            self.find_supernode_latest_confirmed_descendant::<E>(
                confirmed_root,
                head_root,
                unrealized_justified_checkpoint,
                current_slot,
                proto_array,
                pulled_up_head_state,
                canonical_equivocating_indices,
                spec,
            )
        } else {
            Ok(confirmed_root)
        }
    }

    /// Spec: `on_supernode_fast_confirmation`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_supernode_fast_confirmation<E: EthSpec>(
        &mut self,
        head_root: Hash256,
        finalized_checkpoint: Checkpoint,
        unrealized_justified_checkpoint: Checkpoint,
        current_slot: Slot,
        proto_array: &ProtoArray,
        pulled_up_head_state: &BeaconState<E>,
        canonical_equivocating_indices: &BTreeSet<u64>,
        spec: &ChainSpec,
    ) -> Result<(), SupernodeFcrError> {
        self.update_supernode_fast_confirmation_variables::<E>(
            head_root,
            unrealized_justified_checkpoint,
            current_slot,
        );
        self.confirmed_root = self.get_supernode_latest_confirmed::<E>(
            head_root,
            finalized_checkpoint,
            unrealized_justified_checkpoint,
            current_slot,
            proto_array,
            pulled_up_head_state,
            canonical_equivocating_indices,
            spec,
        )?;
        Ok(())
    }

    /// Spec: `get_supernode_safe_execution_block_hash`.
    ///
    /// Matching Gloas, only the parent execution payload of a confirmed beacon block is safe.
    pub fn get_supernode_safe_execution_block_hash(
        &self,
        proto_array: &ProtoArray,
    ) -> Result<ExecutionBlockHash, SupernodeFcrError> {
        let safe_block = proto_array
            .get_block(self.confirmed_root)
            .ok_or(SupernodeFcrError::UnknownBlock(self.confirmed_root))?;
        safe_block
            .execution_payload_parent_hash()
            .map_err(|()| {
                SupernodeFcrError::ProtoArrayError(proto_array::Error::InvalidNodeVariant {
                    block_root: self.confirmed_root,
                })
            })
    }
}

/// Spec: `build_single_attester_slashing`.
pub fn build_single_attester_slashing<E: EthSpec>(
    attester_index: u64,
    data_1: AttestationData,
    signature_1: ConsensusSignature,
    data_2: AttestationData,
    signature_2: ConsensusSignature,
) -> Result<AttesterSlashingPqDas<E>, SupernodeFcrError> {
    Ok(AttesterSlashingPqDas {
        attestation_1: IndexedAttestationPqDas {
            attesting_indices: vec![attester_index].try_into()?,
            data: data_1,
            signature: ConsensusSignatures::<E>::new(vec![signature_1])?,
        },
        attestation_2: IndexedAttestationPqDas {
            attesting_indices: vec![attester_index].try_into()?,
            data: data_2,
            signature: ConsensusSignatures::<E>::new(vec![signature_2])?,
        },
    })
}

/// Spec: `compute_supernode_committee_weight_between_slots`.
pub fn compute_supernode_committee_weight_between_slots<E: EthSpec>(
    balance_source: &BeaconState<E>,
    start_slot: Slot,
    end_slot: Slot,
    spec: &ChainSpec,
) -> Result<u64, SupernodeFcrError> {
    if start_slot > end_slot {
        return Ok(0);
    }
    if is_full_validator_set_covered::<E>(start_slot, end_slot)? {
        return Ok(total_active_balance_or_compute(balance_source, spec)?);
    }

    let participants = collect_slot_committees::<E>(balance_source, start_slot, end_slot, spec)?;
    let current_epoch = balance_source.current_epoch();
    let validators = balance_source.validators();
    let mut sum = 0u64;
    let mut any = false;
    for index in participants {
        if let Some(validator) = validators.get(index)
            && validator.is_active_at(current_epoch)
        {
            sum = sum.saturating_add(validator.effective_balance);
            any = true;
        }
    }
    if !any {
        Ok(0)
    } else {
        Ok(std::cmp::max(spec.effective_balance_increment, sum))
    }
}

/// Spec: `compute_supernode_proposer_score`.
///
/// Full-slot proposer boost equivalent (`PROPOSER_SCORE_BOOST` percent of ONE full unsampled slot
/// committee). MUST NOT divide by `S`, because lean proposers apply 40% boost relative to the
/// audited `1 / S` sample.
pub fn compute_supernode_proposer_score<E: EthSpec>(
    balance_source: &BeaconState<E>,
    proposer_score_boost: u64,
    spec: &ChainSpec,
) -> Result<u64, SupernodeFcrError> {
    let current_epoch = balance_source.current_epoch();
    let mut unslashed_sum = 0u64;
    for validator in balance_source.validators().iter() {
        if validator.is_active_at(current_epoch) && !validator.slashed {
            unslashed_sum = unslashed_sum.saturating_add(validator.effective_balance);
        }
    }
    let total_balance = std::cmp::max(spec.effective_balance_increment, unslashed_sum);
    let full_slot_weight = total_balance.safe_div(E::slots_per_epoch())?;
    Ok(((u128::from(full_slot_weight) * u128::from(proposer_score_boost)) / 100) as u64)
}

/// Spec: `compute_supernode_sampling_margin`.
///
/// Finite-sample concentration buffer between the unsampled 128-subnet broadcast and the secret
/// `1 / S` audited committee. Scales as `sqrt(num_slots)` and collapses to `0` when `S <= 1`.
pub fn compute_supernode_sampling_margin<E: EthSpec>(
    balance_source: &BeaconState<E>,
    start_slot: Slot,
    end_slot: Slot,
    spec: &ChainSpec,
) -> Result<u64, SupernodeFcrError> {
    if start_slot > end_slot {
        return Ok(0);
    }
    let current_epoch = balance_source.current_epoch();
    let active_count = balance_source
        .validators()
        .iter()
        .filter(|v| v.is_active_at(current_epoch))
        .count();
    let s = E::get_committee_count_per_slot_pq_das(active_count, spec)?;
    if s <= 1 {
        return Ok(0);
    }

    let num_slots = end_slot.as_u64().safe_sub(start_slot.as_u64())?.safe_add(1)?;
    let single_slot_weight =
        total_active_balance_or_compute(balance_source, spec)?.safe_div(E::slots_per_epoch())?;
    let sqrt_slots_scaled =
        (u128::from(num_slots) * u128::from(SUPERNODE_SAMPLING_MARGIN_SCALE)).isqrt();
    let numerator = u128::from(single_slot_weight)
        * u128::from(SUPERNODE_SAMPLING_MARGIN_BPS)
        * sqrt_slots_scaled;
    let denominator = u128::from(SUPERNODE_SAMPLING_MARGIN_SCALE) * 100;
    Ok((numerator / denominator) as u64)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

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

fn collect_slot_committees<E: EthSpec>(
    shuffling_source: &BeaconState<E>,
    start_slot: Slot,
    end_slot: Slot,
    spec: &ChainSpec,
) -> Result<BTreeSet<usize>, SupernodeFcrError> {
    let mut participants = BTreeSet::new();
    let mut caches: HashMap<Epoch, Arc<CommitteeCache>> = HashMap::new();
    let mut slot_u64 = start_slot.as_u64();
    let end_u64 = end_slot.as_u64();

    while slot_u64 <= end_u64 {
        let slot = Slot::new(slot_u64);
        let epoch = slot.epoch(E::slots_per_epoch());
        let cache = match caches.get(&epoch) {
            Some(c) => c.clone(),
            None => {
                let c = committee_cache_for_epoch(shuffling_source, epoch, spec)?;
                caches.insert(epoch, c.clone());
                c
            }
        };
        let committees_count = cache.committees_per_slot();
        for c_idx in 0..committees_count {
            if let Some(committee) = cache.get_beacon_committee(slot, c_idx) {
                participants.extend(committee.committee.iter().copied());
            }
        }
        slot_u64 = slot_u64.safe_add(1)?;
    }

    Ok(participants)
}

fn total_active_balance_or_compute<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<u64, BeaconStateError> {
    match state.get_total_active_balance() {
        Ok(total) => Ok(total),
        Err(BeaconStateError::TotalActiveBalanceCacheUninitialized) => {
            let epoch = state.current_epoch();
            let mut sum = 0u64;
            for validator in state.validators().iter() {
                if validator.is_active_at(epoch) {
                    sum = sum.saturating_add(validator.effective_balance);
                }
            }
            Ok(std::cmp::max(spec.effective_balance_increment, sum))
        }
        Err(e) => Err(e),
    }
}

fn get_block_slot(proto_array: &ProtoArray, root: Hash256) -> Result<Slot, SupernodeFcrError> {
    Ok(proto_array
        .get_block(root)
        .ok_or(SupernodeFcrError::UnknownBlock(root))?
        .slot())
}

fn get_block_epoch<E: EthSpec>(
    proto_array: &ProtoArray,
    root: Hash256,
) -> Result<Epoch, SupernodeFcrError> {
    Ok(get_block_slot(proto_array, root)?.epoch(E::slots_per_epoch()))
}

fn get_ancestor(
    proto_array: &ProtoArray,
    block_root: Hash256,
    slot: Slot,
) -> Result<Hash256, SupernodeFcrError> {
    proto_array
        .iter_block_roots(&block_root)
        .find(|(_, s)| *s <= slot)
        .map(|(r, _)| r)
        .ok_or(SupernodeFcrError::UnknownBlock(block_root))
}

fn get_ancestor_roots(
    proto_array: &ProtoArray,
    block_root: Hash256,
    terminal_root: Hash256,
) -> Result<Vec<Hash256>, SupernodeFcrError> {
    let terminal_slot = get_block_slot(proto_array, terminal_root)?;
    let mut roots = Vec::new();
    for (root, slot) in proto_array.iter_block_roots(&block_root) {
        if root == terminal_root {
            roots.reverse();
            return Ok(roots);
        }
        if slot <= terminal_slot {
            return Ok(Vec::new());
        }
        roots.push(root);
    }
    Ok(Vec::new())
}

fn get_checkpoint_block_root<E: EthSpec>(
    proto_array: &ProtoArray,
    block_root: Hash256,
    epoch: Epoch,
) -> Option<Hash256> {
    let target_slot = epoch.start_slot(E::slots_per_epoch());
    proto_array
        .iter_block_roots(&block_root)
        .find(|(_, slot)| *slot <= target_slot)
        .map(|(root, _)| root)
}

fn get_checkpoint_for_block<E: EthSpec>(
    proto_array: &ProtoArray,
    block_root: Hash256,
    epoch: Epoch,
) -> Option<Checkpoint> {
    Some(Checkpoint {
        epoch,
        root: get_checkpoint_block_root::<E>(proto_array, block_root, epoch)?,
    })
}

fn get_current_target<E: EthSpec>(
    proto_array: &ProtoArray,
    head_root: Hash256,
    pulled_up_head_state: &BeaconState<E>,
) -> Result<Option<Checkpoint>, BeaconStateError> {
    let round_start_epoch = pulled_up_head_state.current_round_start_epoch()?;
    Ok(get_checkpoint_for_block::<E>(
        proto_array,
        head_root,
        round_start_epoch,
    ))
}

fn is_start_slot_at_epoch<E: EthSpec>(slot: Slot) -> bool {
    slot.as_u64().is_multiple_of(E::slots_per_epoch())
}

fn is_full_validator_set_covered<E: EthSpec>(
    start_slot: Slot,
    end_slot: Slot,
) -> Result<bool, ArithError> {
    let spe = E::slots_per_epoch();
    let start_full_epoch = start_slot.safe_add(spe.safe_sub(1)?)?.epoch(spe);
    let end_full_epoch = end_slot.safe_add(1)?.epoch(spe);
    Ok(start_full_epoch < end_full_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::Keypair;
    use fixed_bytes::FixedBytesExtended;
    use proto_array::{Block, ExecutionStatus, ProtoArrayForkChoice};
    use ssz_types::FixedVector;
    use state_processing::{
        common::DepositDataTree, epoch_cache::initialize_epoch_cache, per_slot_processing,
    };
    use std::time::Duration;
    use tree_hash::TreeHash;
    use types::{
        AttestationShufflingId, Bytes40, Deposit, DepositData, ForkName, MinimalEthSpec,
        test_utils::generate_deterministic_keypairs, xmss_sign,
    };
    use xmss::XmssSecretKey;

    type E = MinimalEthSpec;
    const ETH: u64 = 1_000_000_000;

    fn make_state(num_validators: usize, fork_epoch: u64) -> (BeaconState<E>, Vec<Keypair>, ChainSpec) {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_das_fork_epoch = Some(Epoch::new(fork_epoch));
        spec.proposer_score_boost = 40;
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
            Hash256::repeat_byte(0x44),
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
        (state, keypairs, spec)
    }

    fn exec_hash(n: u64) -> ExecutionBlockHash {
        ExecutionBlockHash::from_root(Hash256::from_low_u64_be(n))
    }

    fn make_chain(
        anchor_slot: Slot,
        end_slot: Slot,
        anchor_root: Hash256,
        cp: Checkpoint,
        spec: &ChainSpec,
    ) -> (ProtoArrayForkChoice, Vec<(Slot, Hash256)>) {
        let id = AttestationShufflingId::from_components(Epoch::new(0), Hash256::ZERO);
        let mut fc = ProtoArrayForkChoice::new::<E>(
            anchor_slot,
            anchor_slot,
            Hash256::ZERO,
            cp,
            cp,
            id.clone(),
            id.clone(),
            ExecutionStatus::NotYetRevealed(exec_hash(
                anchor_slot.as_u64() + 1,
            )),
            Some(exec_hash(1000 + anchor_slot.as_u64())),
            Some(exec_hash(
                anchor_slot.as_u64() + 1,
            )),
            0,
            spec,
        )
        .unwrap();
        fc.on_payload_envelope_received(
            anchor_root,
            ExecutionStatus::Valid(exec_hash(
                anchor_slot.as_u64() + 1,
            )),
        )
        .unwrap();

        let mut chain = vec![(anchor_slot, anchor_root)];
        let mut prev_root = anchor_root;
        let mut prev_exec = exec_hash(anchor_slot.as_u64() + 1);
        for s in (anchor_slot.as_u64() + 1)..=end_slot.as_u64() {
            let root = Hash256::from_low_u64_be(s + 1);
            let exec = exec_hash(s + 1);
            fc.process_block::<E>(
                Block {
                    slot: Slot::new(s),
                    root,
                    parent_root: Some(prev_root),
                    state_root: Hash256::ZERO,
                    target_root: root,
                    current_epoch_shuffling_id: id.clone(),
                    next_epoch_shuffling_id: id.clone(),
                    justified_checkpoint: cp,
                    finalized_checkpoint: cp,
                    execution_status: ExecutionStatus::NotYetRevealed(exec),
                    unrealized_justified_checkpoint: Some(cp),
                    unrealized_finalized_checkpoint: Some(cp),
                    execution_payload_parent_hash: Some(prev_exec),
                    execution_payload_block_hash: Some(exec),
                    proposer_index: Some(0),
                    payload_received: false,
                    current_ffg_round: 1,
                    finalized_round: 0,
                },
                Slot::new(s),
                spec,
                Duration::ZERO,
            )
            .unwrap();
            fc.on_payload_envelope_received(root, ExecutionStatus::Valid(exec))
                .unwrap();
            chain.push((Slot::new(s), root));
            prev_root = root;
            prev_exec = exec;
        }
        (fc, chain)
    }

    fn sign_single_att(
        state: &BeaconState<E>,
        attester_index: u64,
        committee_index: u64,
        data: AttestationData,
        bls_kp: &Keypair,
        xmss_sk: Option<&XmssSecretKey>,
        leaf_index: u32,
        spec: &ChainSpec,
    ) -> SingleAttestationPqDas {
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        let domain = spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signing_root = data.signing_root(domain);
        let signature = if let Some(sk) = xmss_sk {
            ConsensusSignature::from_xmss(&xmss_sign(sk, signing_root, leaf_index).unwrap())
        } else {
            ConsensusSignature::from_bls(&bls_kp.sk.sign(signing_root))
        };
        SingleAttestationPqDas {
            committee_index,
            attester_index,
            data,
            signature,
        }
    }

    #[test]
    fn supernode_sampling_margin_scaling_and_collapse_at_s_eq_1() {
        let (state_s1, _, spec) = make_state(32, 1);
        assert_eq!(
            compute_supernode_sampling_margin::<E>(&state_s1, Slot::new(8), Slot::new(8), &spec)
                .unwrap(),
            0
        );
        assert_eq!(
            compute_supernode_sampling_margin::<E>(&state_s1, Slot::new(8), Slot::new(15), &spec)
                .unwrap(),
            0
        );

        let (state_s2, _, spec) = make_state(64, 1);
        let single_slot_weight =
            state_s2.get_total_active_balance().unwrap() / E::slots_per_epoch();
        // 1 slot => sqrt(1) * 3% = 3% of single-slot weight.
        let m1 =
            compute_supernode_sampling_margin::<E>(&state_s2, Slot::new(8), Slot::new(8), &spec)
                .unwrap();
        assert_eq!(m1, single_slot_weight * 3 / 100);
        // 4 slots => sqrt(4) * 3% = 6% of single-slot weight.
        let m4 =
            compute_supernode_sampling_margin::<E>(&state_s2, Slot::new(8), Slot::new(11), &spec)
                .unwrap();
        assert_eq!(m4, single_slot_weight * 6 / 100);
    }

    #[test]
    fn supernode_proposer_score_full_slot_not_divided_by_s() {
        let (state_s2, _, spec) = make_state(64, 1);
        let total = state_s2.get_total_active_balance().unwrap();
        let full_slot_boost = (total / E::slots_per_epoch()) * 40 / 100;
        let got = compute_supernode_proposer_score::<E>(&state_s2, 40, &spec).unwrap();
        assert_eq!(got, full_slot_boost);
        assert_eq!(got, full_slot_boost / 2 * 2);
        assert!(got > full_slot_boost / 2);
    }

    #[test]
    fn supernode_single_attestation_dual_mode_and_three_clause_slashing() {
        let (mut state, keypairs, spec) = make_state(64, 1);
        let slot = state.slot(); // slot 8 (epoch 1)
        let cache = state
            .initialize_committee_cache(state.current_epoch(), &spec)
            .unwrap();
        let c0 = cache.get_beacon_committee(slot, 0).unwrap().committee.to_vec();
        let pq_val = c0[0];
        let bls_val = c0[1];
        let xmss_sk = XmssSecretKey::from_seed_pruned(&[9; 32], 0..=15).unwrap();
        {
            let v = state.get_validator_mut(pq_val).unwrap();
            v.pq_pubkey = Bytes40::from(xmss_sk.public_key().to_bytes());
            v.pq_activation_epoch = Some(Epoch::new(0));
        }

        let anchor_root = Hash256::from_low_u64_be(slot.as_u64() + 1);
        let cp = Checkpoint {
            epoch: Epoch::new(1),
            root: anchor_root,
        };
        let (fc, chain) = make_chain(slot, Slot::new(31), anchor_root, cp, &spec);
        let proto_array = fc.core_proto_array();
        let root_8 = chain[0].1;
        let root_9 = chain[1].1;
        let root_16 = chain[8].1;
        let root_24 = chain[16].1;
        let cp_1 = Checkpoint {
            epoch: Epoch::new(1),
            root: root_8,
        };
        let cp_2 = Checkpoint {
            epoch: Epoch::new(2),
            root: root_16,
        };
        let cp_3 = Checkpoint {
            epoch: Epoch::new(3),
            root: root_24,
        };

        let mut fcr = SupernodeFastConfirmationStore::new(cp, cp, &BTreeSet::new(), 25, 40);

        // 1. Valid PQ-active (leanXMSS) and legacy BLS attestations ingest cleanly without mutating
        //    canonical proto_array votes!
        let pq_data_1 = AttestationData {
            slot,
            index: 0,
            beacon_block_root: root_8,
            source: cp_1,
            target: cp_1,
        };
        let pq_att_1 = sign_single_att(
            &state,
            pq_val as u64,
            0,
            pq_data_1.clone(),
            &keypairs[pq_val],
            Some(&xmss_sk),
            0,
            &spec,
        );
        assert!(
            fcr.on_supernode_single_attestation(
                &pq_att_1,
                Slot::new(25),
                proto_array,
                &BTreeSet::new(),
                &state,
                &spec
            )
            .unwrap()
            .is_none()
        );
        let bls_data_1 = AttestationData {
            slot,
            index: 0,
            beacon_block_root: root_8,
            source: cp_1,
            target: cp_1,
        };
        let bls_att_1 = sign_single_att(
            &state,
            bls_val as u64,
            0,
            bls_data_1,
            &keypairs[bls_val],
            None,
            0,
            &spec,
        );
        assert!(
            fcr.on_supernode_single_attestation(
                &bls_att_1,
                Slot::new(25),
                proto_array,
                &BTreeSet::new(),
                &state,
                &spec
            )
            .unwrap()
            .is_none()
        );
        assert!(fc.votes().is_empty(), "canonical latest_messages must stay untouched");
        assert!(fcr.gossip_latest_messages.contains_key(&(pq_val as u64)));
        assert!(fcr.gossip_latest_messages.contains_key(&(bls_val as u64)));

        // 2. Clause 1: Same-epoch equivocation by PQ validator returns AttesterSlashingPqDas.
        let pq_data_equiv = AttestationData {
            slot: Slot::new(slot.as_u64() + 1),
            index: 0,
            beacon_block_root: root_9,
            source: cp_1,
            target: cp_1,
        };
        let pq_att_equiv = sign_single_att(
            &state,
            pq_val as u64,
            0,
            pq_data_equiv,
            &keypairs[pq_val],
            Some(&xmss_sk),
            1,
            &spec,
        );
        // Put pq_val in slot 9 committee lookup via its actual slot/committee assignment.
        let (s9_c_idx, _) = (0..cache.committees_per_slot())
            .find_map(|ci| {
                let c = cache.get_beacon_committee(Slot::new(slot.as_u64() + 1), ci)?;
                c.committee.contains(&pq_val).then_some((ci, ()))
            })
            .unwrap_or((0, ()));
        // Use a same-slot different-index equivocation if pq_val is only in slot 8.
        let (eq_att, is_same_epoch) = if cache
            .get_beacon_committee(Slot::new(slot.as_u64() + 1), s9_c_idx)
            .is_some_and(|c| c.committee.contains(&pq_val))
        {
            let mut a = pq_att_equiv;
            a.committee_index = s9_c_idx;
            (a, true)
        } else {
            let eq_data = AttestationData {
                slot,
                index: 0,
                beacon_block_root: root_8,
                source: Checkpoint {
                    epoch: Epoch::new(0),
                    root: root_8,
                },
                target: cp_1,
            };
            (
                sign_single_att(
                    &state,
                    pq_val as u64,
                    0,
                    eq_data,
                    &keypairs[pq_val],
                    Some(&xmss_sk),
                    1,
                    &spec,
                ),
                true,
            )
        };
        assert!(is_same_epoch);
        let slashing = fcr
            .on_supernode_single_attestation(
                &eq_att,
                Slot::new(25),
                proto_array,
                &BTreeSet::new(),
                &state,
                &spec,
            )
            .unwrap();
        assert!(slashing.is_some(), "same-epoch equivocation must produce slashing");
        assert!(fcr.gossip_equivocating_indices.contains(&(pq_val as u64)));

        // 3. Clause 2: FFG double vote across two epochs (same target.epoch = 1, different source).
        let mut fcr_ffg = SupernodeFastConfirmationStore::new(cp, cp, &BTreeSet::new(), 25, 40);
        let mut state_ep2 = state.clone();
        *state_ep2.slot_mut() = Slot::new(16);
        state_ep2.build_caches(&spec).unwrap();
        state_ep2.force_build_total_active_balance_cache(&spec).unwrap();
        let mut state_ep3 = state.clone();
        *state_ep3.slot_mut() = Slot::new(24);
        state_ep3.build_caches(&spec).unwrap();
        state_ep3.force_build_total_active_balance_cache(&spec).unwrap();

        let (v_ep1_slot, v_ep1_ci) = find_assigned_slot(&state, Epoch::new(1), bls_val, &spec);
        let (v_ep2_slot, v_ep2_ci) = find_assigned_slot(&state_ep2, Epoch::new(2), bls_val, &spec);
        let (v_ep3_slot, v_ep3_ci) = find_assigned_slot(&state_ep3, Epoch::new(3), bls_val, &spec);
        let root_for = |s: Slot| chain[(s.as_u64() - slot.as_u64()) as usize].1;

        let att_ep1 = sign_single_att(
            &state,
            bls_val as u64,
            v_ep1_ci,
            AttestationData {
                slot: v_ep1_slot,
                index: 0,
                beacon_block_root: root_for(v_ep1_slot),
                source: cp_1,
                target: cp_1,
            },
            &keypairs[bls_val],
            None,
            0,
            &spec,
        );
        assert!(
            fcr_ffg
                .on_supernode_single_attestation(
                    &att_ep1,
                    Slot::new(25),
                    proto_array,
                    &BTreeSet::new(),
                    &state,
                    &spec
                )
                .unwrap()
                .is_none()
        );
        let att_double = sign_single_att(
            &state_ep2,
            bls_val as u64,
            v_ep2_ci,
            AttestationData {
                slot: v_ep2_slot,
                index: 0,
                beacon_block_root: root_for(v_ep2_slot),
                source: cp_2, // different source for same target epoch 1
                target: cp_1,
            },
            &keypairs[bls_val],
            None,
            0,
            &spec,
        );
        assert!(
            fcr_ffg
                .on_supernode_single_attestation(
                    &att_double,
                    Slot::new(32),
                    proto_array,
                    &BTreeSet::new(),
                    &state_ep2,
                    &spec
                )
                .unwrap()
                .is_some(),
            "FFG double vote must produce slashing"
        );

        // 4. Clause 3: FFG surround vote (outer: source=1, target=3 surrounds inner: source=2, target=2).
        let mut fcr_sur = SupernodeFastConfirmationStore::new(cp, cp, &BTreeSet::new(), 25, 40);
        let inner = sign_single_att(
            &state_ep2,
            bls_val as u64,
            v_ep2_ci,
            AttestationData {
                slot: v_ep2_slot,
                index: 0,
                beacon_block_root: root_for(v_ep2_slot),
                source: cp_2,
                target: cp_2,
            },
            &keypairs[bls_val],
            None,
            0,
            &spec,
        );
        assert!(
            fcr_sur
                .on_supernode_single_attestation(
                    &inner,
                    Slot::new(32),
                    proto_array,
                    &BTreeSet::new(),
                    &state_ep2,
                    &spec
                )
                .unwrap()
                .is_none()
        );
        let outer = sign_single_att(
            &state_ep3,
            bls_val as u64,
            v_ep3_ci,
            AttestationData {
                slot: v_ep3_slot,
                index: 0,
                beacon_block_root: root_for(v_ep3_slot),
                source: cp_1,
                target: cp_3,
            },
            &keypairs[bls_val],
            None,
            0,
            &spec,
        );
        assert!(
            fcr_sur
                .on_supernode_single_attestation(
                    &outer,
                    Slot::new(32),
                    proto_array,
                    &BTreeSet::new(),
                    &state_ep3,
                    &spec
                )
                .unwrap()
                .is_some(),
            "FFG surround vote must produce slashing"
        );

        // Evidence pruning bounds epoch_evidence and round_evidence.
        fcr_sur.prune_supernode_evidence(Epoch::new(10), 2, 1);
        assert!(fcr_sur.epoch_evidence.is_empty());
        assert_eq!(fcr_sur.round_evidence.get(&(bls_val as u64)).unwrap().len(), 1);
    }

    fn find_assigned_slot(
        state: &BeaconState<E>,
        epoch: Epoch,
        val_idx: usize,
        spec: &ChainSpec,
    ) -> (Slot, u64) {
        let cache = state.initialize_committee_cache(epoch, spec).unwrap();
        for s in epoch.slot_iter(E::slots_per_epoch()) {
            for ci in 0..cache.committees_per_slot() {
                if let Some(c) = cache.get_beacon_committee(s, ci)
                    && c.committee.contains(&val_idx)
                {
                    return (s, ci);
                }
            }
        }
        panic!("validator {val_idx} not assigned in epoch {epoch}");
    }

    #[test]
    fn supernode_fast_confirmation_end_to_end_multi_epoch_and_revert() {
        let (mut state, keypairs, spec) = make_state(64, 1); // S = 2
        let start_slot = state.slot(); // slot 8 (epoch 1)
        let anchor_root = Hash256::from_low_u64_be(start_slot.as_u64() + 1);
        let cp_0 = Checkpoint {
            epoch: Epoch::new(0),
            root: anchor_root,
        };
        let cp_1 = Checkpoint {
            epoch: Epoch::new(1),
            root: anchor_root,
        };
        *state.current_justified_checkpoint_mut() = cp_0;
        let (fc, chain) = make_chain(start_slot, Slot::new(18), anchor_root, cp_0, &spec);
        let proto_array = fc.core_proto_array();
        let mut fcr = SupernodeFastConfirmationStore::new(cp_0, cp_0, &BTreeSet::new(), 25, 40);

        // Feed all unsampled committees for epoch 1 (slots 8..16) voting for current slot head,
        // with source = cp_0, target = cp_1.
        let cache = state
            .initialize_committee_cache(Epoch::new(1), &spec)
            .unwrap();
        for s_offset in 0..E::slots_per_epoch() {
            let s = Slot::new(start_slot.as_u64() + s_offset);
            let block_root = chain[s_offset as usize].1;
            for ci in 0..cache.committees_per_slot() {
                let c = cache.get_beacon_committee(s, ci).unwrap();
                for &v_idx in c.committee {
                    let att = sign_single_att(
                        &state,
                        v_idx as u64,
                        ci,
                        AttestationData {
                            slot: s,
                            index: 0,
                            beacon_block_root: block_root,
                            source: cp_0,
                            target: cp_1,
                        },
                        &keypairs[v_idx],
                        None,
                        0,
                        &spec,
                    );
                    assert!(
                        fcr.on_supernode_single_attestation(
                            &att,
                            Slot::new(s.as_u64() + 1),
                            proto_array,
                            &BTreeSet::new(),
                            &state,
                            &spec
                        )
                        .unwrap()
                        .is_none()
                    );
                }
            }

            // Confirm the slot head at slot + 1!
            fcr.on_supernode_fast_confirmation::<E>(
                block_root,
                cp_0,
                cp_0,
                Slot::new(s.as_u64() + 1),
                proto_array,
                &state,
                &BTreeSet::new(),
                &spec,
            )
            .unwrap();
            assert_eq!(fcr.confirmed_root, block_root, "slot {s} must confirm at {}", s + 1);
        }

        // Supernode justified checkpoint advanced ahead of canonical unrealized cp_0 via 2/3 votes!
        assert_eq!(fcr.supernode_justified_checkpoint, cp_1);

        // Safe execution block hash is the PARENT payload hash of confirmed_root (slot 15 -> parent slot 14 exec hash = 15).
        assert_eq!(
            fcr.get_supernode_safe_execution_block_hash(proto_array)
                .unwrap(),
            exec_hash(15)
        );

        // Advance into epoch 2 while on-chain round 1 stays open (unrealized still cp_0,
        // current_round_start_epoch stays 1): supernode votes on slot 16 keep confirming root_16!
        *state.slot_mut() = Slot::new(16);
        state.build_caches(&spec).unwrap();
        state.force_build_total_active_balance_cache(&spec).unwrap();
        let root_16 = chain[8].1;
        let cache_ep2 = state
            .initialize_committee_cache(Epoch::new(2), &spec)
            .unwrap();
        for ci in 0..cache_ep2.committees_per_slot() {
            let c = cache_ep2.get_beacon_committee(Slot::new(16), ci).unwrap();
            for &v_idx in c.committee {
                let att = sign_single_att(
                    &state,
                    v_idx as u64,
                    ci,
                    AttestationData {
                        slot: Slot::new(16),
                        index: 0,
                        beacon_block_root: root_16,
                        source: cp_0,
                        target: cp_1,
                    },
                    &keypairs[v_idx],
                    None,
                    0,
                    &spec,
                );
                fcr.on_supernode_single_attestation(
                    &att,
                    Slot::new(17),
                    proto_array,
                    &BTreeSet::new(),
                    &state,
                    &spec,
                )
                .unwrap();
            }
        }
        fcr.on_supernode_fast_confirmation::<E>(
            root_16,
            cp_0,
            cp_0,
            Slot::new(17),
            proto_array,
            &state,
            &BTreeSet::new(),
            &spec,
        )
        .unwrap();
        assert_eq!(fcr.confirmed_root, root_16);

        // Broken synchrony / off-chain head safely reverts confirmed_root back to finalized_checkpoint.root!
        let off_chain_root = Hash256::from_low_u64_be(9999);
        let mut fc_fork = fc;
        fc_fork
            .process_block::<E>(
                Block {
                    slot: Slot::new(17),
                    root: off_chain_root,
                    parent_root: Some(anchor_root),
                    state_root: Hash256::ZERO,
                    target_root: off_chain_root,
                    current_epoch_shuffling_id: AttestationShufflingId::from_components(
                        Epoch::new(0),
                        Hash256::ZERO,
                    ),
                    next_epoch_shuffling_id: AttestationShufflingId::from_components(
                        Epoch::new(0),
                        Hash256::ZERO,
                    ),
                    justified_checkpoint: cp_0,
                    finalized_checkpoint: cp_0,
                    execution_status: ExecutionStatus::NotYetRevealed(
                        exec_hash(9999),
                    ),
                    unrealized_justified_checkpoint: Some(cp_0),
                    unrealized_finalized_checkpoint: Some(cp_0),
                    execution_payload_parent_hash: Some(exec_hash(9)),
                    execution_payload_block_hash: Some(exec_hash(9999)),
                    proposer_index: Some(0),
                    payload_received: false,
                    current_ffg_round: 1,
                    finalized_round: 0,
                },
                Slot::new(17),
                &spec,
                Duration::ZERO,
            )
            .unwrap();
        fcr.on_supernode_fast_confirmation::<E>(
            off_chain_root,
            cp_0,
            cp_0,
            Slot::new(18),
            fc_fork.core_proto_array(),
            &state,
            &BTreeSet::new(),
            &spec,
        )
        .unwrap();
        assert_eq!(fcr.confirmed_root, cp_0.root);
    }
}
