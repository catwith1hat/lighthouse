//! Secret VRF-audited attestation packing for `pq_das` blocks (`specs/_features/pq_das/validator.md`).
//!
//! Only attestations belonging to the block's secret-audited committees (`get_block_audited_slot_range`
//! + `compute_audited_committee_index`) are eligible. Candidates are ranked by descending
//! `effective_balance` (with PQ status as tie-break) to maximize proposer rewards within
//! `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` and `MAX_ATTESTATIONS_PQ_DAS`.

use crate::BlockProductionError;
use crate::single_attestation_pool::{PooledSignaturePqDas, SingleAttestationPoolPqDas};
use ssz::ProgressiveBitList;
use ssz_types::BitVector;
use state_processing::per_block_processing::pq_das::{
    compute_audited_committee_index, get_block_audited_slot_range,
    verify_validator_signature_pq_das,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::{
    AttestationData, AttestationPqDas, BeaconState, BeaconStateError, ChainSpec,
    ConsensusSignature, ConsensusSignatures, Domain, EthSpec, Hash256, SignedRoot, Slot,
};

struct Candidate<'a> {
    effective_balance: u64,
    is_pq: bool,
    attester_index: u64,
    data: &'a AttestationData,
    data_root: Hash256,
    expected_committee: u64,
    pooled: &'a PooledSignaturePqDas,
}

struct Group<'a> {
    data: &'a AttestationData,
    committee_index: u64,
    signatures: BTreeMap<u64, &'a ConsensusSignature>,
}

/// Packs valid secret-audited single attestations from `pool` into `AttestationPqDas` containers
/// for a block built on `state` (already advanced to the block's slot, with `ops_state` parent
/// payload applied and previous/current committee caches built).
pub fn compute_block_attestations_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    parent_slot: Slot,
    audit_seed: Hash256,
    pool: &SingleAttestationPoolPqDas,
    max_signatures: usize,
    spec: &ChainSpec,
) -> Result<Vec<AttestationPqDas<E>>, BlockProductionError> {
    let BeaconState::PqDas(pq_state) = state else {
        return Err(BlockProductionError::BeaconStateError(
            BeaconStateError::IncorrectStateVariant,
        ));
    };

    let audited_slots: HashSet<Slot> = get_block_audited_slot_range(state, parent_slot, spec)?
        .into_iter()
        .collect();
    if audited_slots.is_empty() || max_signatures == 0 {
        return Ok(vec![]);
    }

    let max_attestations = E::MaxAttestationsPqDas::to_usize();
    let mut candidates: Vec<Candidate<'_>> = Vec::new();
    let mut expected_committees: HashMap<Slot, u64> = HashMap::new();

    for pooled_att in pool.iter() {
        let data = &pooled_att.data;
        if !audited_slots.contains(&data.slot) || data.index >= 2 {
            continue;
        }
        if state.is_attestation_same_slot(data)? && data.index != 0 {
            continue;
        }

        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        if att_epoch >= pq_state.current_round_start_epoch {
            if data.target.epoch != pq_state.current_round_start_epoch
                || data.source != pq_state.current_justified_checkpoint
            {
                continue;
            }
        } else if pq_state.current_ffg_round <= 1
            || data.target.epoch != pq_state.previous_round_start_epoch
            || data.source != pq_state.previous_justified_checkpoint
        {
            continue;
        }

        let expected_committee = match expected_committees.get(&data.slot) {
            Some(&idx) => idx,
            None => {
                let committee_count = state.get_committee_count_at_slot(data.slot)?;
                let idx = compute_audited_committee_index(audit_seed, data.slot, committee_count)
                    .map_err(|e| {
                        BlockProductionError::BeaconStateError(BeaconStateError::ArithError(e))
                    })?;
                expected_committees.insert(data.slot, idx);
                idx
            }
        };

        let committee = state
            .get_beacon_committee(data.slot, expected_committee)?
            .committee;
        let domain = spec.get_domain(
            att_epoch,
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signing_root = data.signing_root(domain);
        let data_root = data.tree_hash_root();

        for (&attester_index, pooled) in &pooled_att.signatures {
            if pooled.committee_index != expected_committee {
                continue;
            }
            if !committee.contains(&(attester_index as usize)) {
                continue;
            }
            let Ok(validator) = state.get_validator(attester_index as usize) else {
                continue;
            };
            if !verify_validator_signature_pq_das(
                state,
                attester_index as usize,
                att_epoch,
                signing_root,
                &pooled.signature,
            )? {
                continue;
            }
            candidates.push(Candidate {
                effective_balance: validator.effective_balance,
                is_pq: validator.is_pq_validator(att_epoch),
                attester_index,
                data,
                data_root,
                expected_committee,
                pooled,
            });
        }
    }

    // Prioritize highest effective_balance first (with PQ status as tie-break) to maximize
    // proposer rewards.
    candidates.sort_by_key(|c| {
        (
            std::cmp::Reverse(c.effective_balance),
            if c.is_pq { 0u8 } else { 1u8 },
            c.attester_index,
            c.data.slot,
            c.data_root,
        )
    });

    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut group_positions: HashMap<Hash256, usize> = HashMap::new();
    let mut signature_count = 0usize;

    for candidate in candidates {
        if signature_count >= max_signatures {
            break;
        }
        let position = match group_positions.get(&candidate.data_root) {
            Some(&pos) => pos,
            None => {
                if groups.len() >= max_attestations {
                    continue;
                }
                let pos = groups.len();
                groups.push(Group {
                    data: candidate.data,
                    committee_index: candidate.expected_committee,
                    signatures: BTreeMap::new(),
                });
                group_positions.insert(candidate.data_root, pos);
                pos
            }
        };
        let group = &mut groups[position];
        if let std::collections::btree_map::Entry::Vacant(entry) =
            group.signatures.entry(candidate.attester_index)
        {
            entry.insert(&candidate.pooled.signature);
            signature_count = signature_count.saturating_add(1);
        }
    }

    let mut attestations = Vec::with_capacity(groups.len());
    for group in groups {
        if group.signatures.is_empty() {
            continue;
        }
        let committee = state
            .get_beacon_committee(group.data.slot, group.committee_index)?
            .committee;
        let mut aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
        for (bit_pos, &validator_index) in committee.iter().enumerate() {
            if group.signatures.contains_key(&(validator_index as u64)) {
                let _ = aggregation_bits.set(bit_pos, true);
            }
        }
        let mut committee_bits = BitVector::<E::MaxCommitteesPerSlotPqDas>::new();
        let _ = committee_bits.set(group.committee_index as usize, true);
        let signatures = ConsensusSignatures::<E>::new(
            group.signatures.values().copied().cloned().collect(),
        )
        .map_err(BlockProductionError::SszTypesError)?;

        attestations.push(AttestationPqDas {
            aggregation_bits,
            data: group.data.clone(),
            signature: signatures,
            committee_bits,
        });
    }

    Ok(attestations)
}
