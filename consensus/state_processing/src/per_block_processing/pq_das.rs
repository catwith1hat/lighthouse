//! PQ-DAS (`pq_das`) block processing, dual-mode cryptography (BLS + leanXMSS + VRF),
//! secret VRF-audited committee enforcement, EIP-8483 registration requests, and Curve B
//! PQ reward boost helpers.

use super::{
    ParentBidFields, apply_execution_payload_bid,
    errors::{
        AttestationInvalid, BlockOperationError, BlockProcessingError, ExecutionPayloadBidInvalid,
        ExitInvalid, HeaderInvalid, IndexedAttestationInvalid, IntoWithIndex,
    },
    finish_parent_execution_payload,
    is_valid_indexed_attestation::is_valid_indexed_attestation,
    process_operations::{
        process_attester_slashings, process_bls_to_execution_changes,
        process_consolidation_requests, process_deposit_requests, process_withdrawal_requests,
        process_builder_exit_requests, verify_operation_list_lengths,
    },
    settle_parent_builder_payment,
    signature_sets::Error as SignatureSetError,
    verify_bid_builder,
    verify_proposer_slashing::verify_slashable_headers,
};
use crate::{
    ConsensusContext, VerifySignatures,
    common::{
        attesting_indices_pq_das, increase_balance, initiate_validator_exit, slash_validator,
        update_progressive_balances_cache::update_progressive_balances_on_attestation,
    },
};
use bls::Signature as BlsSignature;
use ethereum_hashing::hash;
use int_to_bytes::{int_to_bytes4, int_to_bytes8};
use integer_sqrt::IntegerSquareRoot;
use rayon::prelude::*;
use safe_arith::{ArithError, SafeArith, SafeArithIter};
use smallvec::SmallVec;
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::{
    AbstractExecPayload, AttestationData, AttestationPqDas, AttestationRef, AuditedSlot,
    BeaconBlockBodyRef, BeaconBlockRef, BeaconState, BeaconStateError, BuilderDepositRequest,
    BuilderIndex, BuilderPqRegistrationRequest, Bytes40, ChainSpec, CommitteeIndex, Domain, Epoch,
    EthSpec, ExecutionRequestsGloas, ExecutionRequestsPqDas, Hash256, IndexedAttestationPqDas,
    ProposerSlashingPqDas, RandaoRevealPqDas, SignedBeaconBlock, SignedExecutionPayloadBidPqDas,
    SignedExecutionPayloadEnvelopePqDas, SignedRoot, SignedVoluntaryExitPqDas, SigningData, Slot,
    ValidatorPqRegistrationRequestPqDas, VrfRoot,
    consts::{
        altair::{
            NUM_FLAG_INDICES, PROPOSER_WEIGHT, TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX,
            TIMELY_TARGET_FLAG_INDEX, WEIGHT_DENOMINATOR,
        },
        gloas::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_BUILDER_VERSION},
        pq_das::{
            DOMAIN_PQ_DAS_AUDIT, PARTICIPATION_FLAG_WEIGHTS as PARTICIPATION_FLAG_WEIGHTS_PQ_DAS,
            PQ_BONUS_SCALE, XMSS_DEPOSIT_PREFIX,
        },
    },
    is_builder_withdrawal_credential, is_valid_vrf_proof, pubkey_xmss_bytes, xmss_verify,
};

use super::ConsensusSignature;

/// Verify `signature` for validator `validator_index` at `epoch` using leanXMSS if PQ-active,
/// or BLS otherwise. Strictly enforces the expected byte length.
pub fn verify_validator_signature_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    validator_index: usize,
    epoch: Epoch,
    signing_root: Hash256,
    signature: &ConsensusSignature,
) -> Result<bool, BeaconStateError> {
    let validator = state.get_validator(validator_index)?;
    if validator.is_pq_validator(epoch) {
        let Some(xmss_sig) = signature.as_xmss() else {
            return Ok(false);
        };
        Ok(xmss_verify(
            &validator.pq_pubkey_xmss(),
            signing_root,
            &xmss_sig,
        ))
    } else {
        let Some(bls_sig) = signature.as_bls() else {
            return Ok(false);
        };
        let Ok(pubkey) = validator.pubkey.decompress() else {
            return Ok(false);
        };
        Ok(bls_sig.verify(&pubkey, signing_root))
    }
}

/// Verify `signature` for builder `builder_index` at `epoch` using leanXMSS if PQ-active,
/// or BLS otherwise. Strictly enforces the expected byte length.
pub fn verify_builder_signature_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    builder_index: BuilderIndex,
    epoch: Epoch,
    signing_root: Hash256,
    signature: &ConsensusSignature,
) -> Result<bool, BeaconStateError> {
    let builder = state.get_builder(builder_index)?;
    if builder.is_pq_builder(epoch) {
        let Some(xmss_sig) = signature.as_xmss() else {
            return Ok(false);
        };
        Ok(xmss_verify(
            &builder.pq_pubkey_xmss(),
            signing_root,
            &xmss_sig,
        ))
    } else {
        let Some(bls_sig) = signature.as_bls() else {
            return Ok(false);
        };
        let Ok(pubkey) = builder.pubkey.decompress() else {
            return Ok(false);
        };
        Ok(bls_sig.verify(&pubkey, signing_root))
    }
}

/// Verify a `pq_das` voluntary exit signature.
///
/// PQ-active validators sign with leanXMSS under `PQ_DAS_FORK_VERSION`; legacy BLS validators
/// preserve EIP-7044 `CAPELLA_FORK_VERSION` compatibility.
pub fn verify_voluntary_exit_signature_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    signed_exit: &SignedVoluntaryExitPqDas,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let exit = &signed_exit.message;
    let validator = state.get_validator(exit.validator_index as usize)?;
    let current_epoch = state.current_epoch();
    if validator.is_pq_validator(current_epoch) {
        let Some(xmss_sig) = signed_exit.signature.as_xmss() else {
            return Ok(false);
        };
        let domain = spec.compute_domain(
            Domain::VoluntaryExit,
            spec.pq_das_fork_version,
            state.genesis_validators_root(),
        );
        Ok(xmss_verify(
            &validator.pq_pubkey_xmss(),
            exit.signing_root(domain),
            &xmss_sig,
        ))
    } else {
        let Some(bls_sig) = signed_exit.signature.as_bls() else {
            return Ok(false);
        };
        let Ok(pubkey) = validator.pubkey.decompress() else {
            return Ok(false);
        };
        let domain = spec.compute_domain(
            Domain::VoluntaryExit,
            spec.capella_fork_version,
            state.genesis_validators_root(),
        );
        Ok(bls_sig.verify(&pubkey, exit.signing_root(domain)))
    }
}

/// Verify the proposer signature of a `SignedBeaconBlock::PqDas`.
pub fn verify_block_signature_pq_das<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    signed_block: &SignedBeaconBlock<E, Payload>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockOperationError<HeaderInvalid>> {
    let block_root = ctxt.get_current_block_root(signed_block)?;
    let proposer_index = ctxt.get_proposer_index(state, spec)?;
    let block = signed_block.message();
    let proposer_epoch = block.slot().epoch(E::slots_per_epoch());
    let domain = spec.get_domain(
        proposer_epoch,
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let signing_root = SigningData {
        object_root: block_root,
        domain,
    }
    .tree_hash_root();
    let sig = signed_block.signature_pq_das()?;
    verify!(
        verify_validator_signature_pq_das(
            state,
            proposer_index as usize,
            proposer_epoch,
            signing_root,
            sig,
        )?,
        HeaderInvalid::ProposalSignatureInvalid
    );
    Ok(())
}

/// Verify the dual-mode signature of a `SignedExecutionPayloadEnvelopePqDas`.
pub fn verify_execution_payload_envelope_signature_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    signed_envelope: &SignedExecutionPayloadEnvelopePqDas<E>,
    spec: &ChainSpec,
) -> Result<bool, SignatureSetError> {
    let envelope = &signed_envelope.message;
    let envelope_epoch = envelope.slot().epoch(E::slots_per_epoch());
    let domain = spec.get_domain(
        envelope_epoch,
        Domain::BeaconBuilder,
        &spec.fork_at_epoch(envelope_epoch),
        state.genesis_validators_root(),
    );
    let signing_root = envelope.signing_root(domain);

    if envelope.builder_index == BUILDER_INDEX_SELF_BUILD {
        let proposer_index = state.latest_block_header().proposer_index as usize;
        Ok(verify_validator_signature_pq_das(
            state,
            proposer_index,
            envelope_epoch,
            signing_root,
            &signed_envelope.signature,
        )?)
    } else {
        Ok(verify_builder_signature_pq_das(
            state,
            envelope.builder_index,
            envelope_epoch,
            signing_root,
            &signed_envelope.signature,
        )?)
    }
}

/// Compute the signing root for a `pq_das` `IndexedAttestationPqDas` using `att_epoch`
/// (derived from `data.slot`, NOT `data.target.epoch`).
pub fn indexed_attestation_signing_root_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_att: &IndexedAttestationPqDas<E>,
    spec: &ChainSpec,
) -> Hash256 {
    let att_epoch = indexed_att.data.slot.epoch(E::slots_per_epoch());
    let domain = spec.get_domain(
        att_epoch,
        Domain::BeaconAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    indexed_att.data.signing_root(domain)
}

/// Verify every 1:1 unaggregated signature in a `pq_das` indexed attestation in parallel.
pub fn verify_indexed_attestation_signatures_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_att: &IndexedAttestationPqDas<E>,
    spec: &ChainSpec,
) -> Result<bool, BlockOperationError<IndexedAttestationInvalid>> {
    let att_epoch = indexed_att.data.slot.epoch(E::slots_per_epoch());
    let signing_root = indexed_attestation_signing_root_pq_das(state, indexed_att, spec);
    let pairs: Vec<(u64, &ConsensusSignature)> = indexed_att
        .attesting_indices
        .iter()
        .copied()
        .zip(indexed_att.signature.iter())
        .collect();

    let results: Vec<Result<bool, BeaconStateError>> = pairs
        .par_iter()
        .map(|&(validator_index, signature)| {
            verify_validator_signature_pq_das(
                state,
                validator_index as usize,
                att_epoch,
                signing_root,
                signature,
            )
        })
        .collect();

    for result in results {
        if !result? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Serial variant of `verify_indexed_attestation_signatures_pq_das` for standalone validation.
pub fn verify_indexed_attestation_signatures_pq_das_serially<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_att: &IndexedAttestationPqDas<E>,
    spec: &ChainSpec,
) -> Result<bool, BlockOperationError<IndexedAttestationInvalid>> {
    let att_epoch = indexed_att.data.slot.epoch(E::slots_per_epoch());
    let signing_root = indexed_attestation_signing_root_pq_das(state, indexed_att, spec);

    for (&validator_index, signature) in indexed_att
        .attesting_indices
        .iter()
        .zip(indexed_att.signature.iter())
    {
        if !verify_validator_signature_pq_das(
            state,
            validator_index as usize,
            att_epoch,
            signing_root,
            signature,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// 3-clause PQ-DAS `is_slashable_attestation_data`:
/// 1. Same-epoch equivocation (`epoch(slot_1) == epoch(slot_2) && data_1 != data_2`)
/// 2. FFG double vote (`target_1.epoch == target_2.epoch && (target_1.root != target_2.root || source_1 != source_2)`)
/// 3. FFG surround vote (`source_1.epoch < source_2.epoch && target_2.epoch < target_1.epoch`)
pub fn is_slashable_attestation_data_pq_das<E: EthSpec>(
    data_1: &AttestationData,
    data_2: &AttestationData,
) -> bool {
    let same_epoch_equivocation = data_1.slot.epoch(E::slots_per_epoch())
        == data_2.slot.epoch(E::slots_per_epoch())
        && data_1 != data_2;
    let ffg_double_vote = data_1.target.epoch == data_2.target.epoch
        && (data_1.target.root != data_2.target.root || data_1.source != data_2.source);
    let ffg_surround_vote =
        data_1.source.epoch < data_2.source.epoch && data_2.target.epoch < data_1.target.epoch;
    same_epoch_equivocation || ffg_double_vote || ffg_surround_vote
}

/// Number of signatures carried by `body.attester_slashings`.
pub fn get_attester_slashing_signature_count<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<usize, ArithError> {
    body.attester_slashings()
        .map(|attester_slashing| {
            attester_slashing
                .attestation_1()
                .attesting_indices_len()
                .safe_add(attester_slashing.attestation_2().attesting_indices_len())
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .safe_sum()
}

/// Total number of attestation and attester-slashing signatures in `body`.
pub fn get_attestation_signature_count<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<usize, ArithError> {
    let attestation_signatures = body
        .attestations()
        .map(|attestation| attestation.num_set_aggregation_bits())
        .safe_sum()?;
    attestation_signatures.safe_add(get_attester_slashing_signature_count(body)?)
}

/// Check per-block attestation and attester-slashing signature budgets (`has_valid_signature_counts`).
pub fn verify_signature_counts_pq_das<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let count = get_attestation_signature_count(body)?;
    block_verify!(
        count as u64 <= spec.max_attestation_signatures_per_block_pq_das,
        BlockProcessingError::AttestationSignaturesLimitExceeded {
            count,
            max: spec.max_attestation_signatures_per_block_pq_das,
        }
    );
    let count = get_attester_slashing_signature_count(body)?;
    block_verify!(
        count as u64 <= spec.max_attester_slashing_signatures_per_block_pq_das,
        BlockProcessingError::AttesterSlashingSignaturesLimitExceeded {
            count,
            max: spec.max_attester_slashing_signatures_per_block_pq_das,
        }
    );
    Ok(())
}

/// Check that every `pq_das` attestation and attester slashing carries 1:1 signatures.
pub fn verify_gossip_signature_lengths_pq_das<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<(), BlockProcessingError> {
    let check = |signatures: usize, participants: usize| {
        if signatures == participants {
            Ok(())
        } else {
            Err(BlockProcessingError::PqDasSignatureCountMismatch {
                signatures,
                participants,
            })
        }
    };
    for vote in body.attestations_pq_das()? {
        check(vote.signature.len(), vote.aggregation_bits.num_set_bits())?;
    }
    for slashing in body.attester_slashings_pq_das()? {
        for vote in [&slashing.attestation_1, &slashing.attestation_2] {
            check(vote.signature.len(), vote.attesting_indices.len())?;
        }
    }
    Ok(())
}

/// Return the smooth relative PQ reward boost (Curve B) in basis points (`0..=5_000`):
/// `bonus(p) = (1 - p^4) / 2`.
pub fn get_pq_reward_bonus_bps<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<u64, BeaconStateError> {
    let total_active_balance = state.get_total_active_balance()?;
    let total_increments = std::cmp::max(
        1u64,
        total_active_balance.safe_div(spec.effective_balance_increment)?,
    );
    let mut pq_balance = 0u64;
    for validator in state.validators() {
        if validator.is_active_at(epoch) && validator.is_pq_validator(epoch) {
            pq_balance.safe_add_assign(validator.effective_balance)?;
        }
    }
    let pq_increments = std::cmp::min(
        pq_balance.safe_div(spec.effective_balance_increment)?,
        total_increments,
    );
    let scale = u128::from(PQ_BONUS_SCALE);
    let q = (u128::from(pq_increments) * scale) / u128::from(total_increments);
    let q4 = (q * q * q * q) / (scale * scale * scale);
    Ok((scale.saturating_sub(q4) / 2) as u64)
}

/// Apply a basis-point PQ reward boost to `amount`.
pub fn apply_pq_bonus(amount: u64, bonus_bps: u64) -> Result<u64, ArithError> {
    let bonus = ((u128::from(amount) * u128::from(bonus_bps)) / u128::from(PQ_BONUS_SCALE)) as u64;
    amount.safe_add(bonus)
}

/// Verify and mix the `pq_das` RANDAO reveal (VRF proof for PQ proposer, BLS sig otherwise).
pub fn process_randao_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    randao_reveal: &RandaoRevealPqDas,
    verify_randao: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let epoch = state.current_epoch();
    let proposer_index = ctxt.get_proposer_index(state, spec)?;
    let proposer = state.get_validator(proposer_index as usize)?;

    if proposer.is_pq_validator(epoch) {
        let proof = randao_reveal
            .as_vrf()
            .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
        if verify_randao.is_true() {
            block_verify!(
                is_valid_vrf_proof(&proof, state.slot(), proposer.vrf_root),
                BlockProcessingError::RandaoSignatureInvalid
            );
        }
        let secret = proof
            .first()
            .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
        let mut preimage = state.get_randao_mix(epoch)?.as_slice().to_vec();
        preimage.extend_from_slice(secret.as_slice());
        preimage.extend_from_slice(&int_to_bytes4(spec.get_domain_constant(Domain::Randao)));
        state.set_randao_mix(epoch, Hash256::from_slice(&hash(&preimage)))?;
    } else {
        let bls_sig = randao_reveal
            .as_bls()
            .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
        if verify_randao.is_true() {
            let pubkey = proposer
                .pubkey
                .decompress()
                .map_err(|_| BlockProcessingError::RandaoSignatureInvalid)?;
            let domain = spec.get_domain(
                epoch,
                Domain::Randao,
                &state.fork(),
                state.genesis_validators_root(),
            );
            let signing_root = epoch.signing_root(domain);
            block_verify!(
                bls_sig.verify(&pubkey, signing_root),
                BlockProcessingError::RandaoSignatureInvalid
            );
        }
        state.update_randao_mix(epoch, &bls_sig)?;
    }
    Ok(())
}

/// Derive the deterministic, ungrindable 32-byte audit seed from the proposer's RANDAO reveal.
pub fn get_proposer_audit_seed<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    body: BeaconBlockBodyRef<E, Payload>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<Hash256, BlockProcessingError> {
    let reveal = body.randao_reveal_pq_das()?;
    let epoch = state.current_epoch();
    let proposer_index = ctxt.get_proposer_index(state, spec)?;
    let proposer = state.get_validator(proposer_index as usize)?;

    if proposer.is_pq_validator(epoch) {
        let proof = reveal
            .as_vrf()
            .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
        let secret = proof
            .first()
            .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
        let mut preimage = Vec::with_capacity(DOMAIN_PQ_DAS_AUDIT.len() + secret.0.len());
        preimage.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
        preimage.extend_from_slice(secret.as_slice());
        Ok(Hash256::from_slice(&hash(&preimage)))
    } else {
        let mut preimage = Vec::with_capacity(DOMAIN_PQ_DAS_AUDIT.len() + reveal.len() + 8);
        preimage.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
        preimage.extend_from_slice(reveal.as_bytes());
        preimage.extend_from_slice(&int_to_bytes8(state.slot().as_u64()));
        Ok(Hash256::from_slice(&hash(&preimage)))
    }
}

/// Return the single secret-audited committee index for `audited_slot`.
pub fn compute_audited_committee_index(
    audit_seed: Hash256,
    audited_slot: Slot,
    committee_count: u64,
) -> Result<CommitteeIndex, ArithError> {
    let mut preimage = [0u8; 40];
    preimage[..32].copy_from_slice(audit_seed.as_slice());
    preimage[32..].copy_from_slice(&int_to_bytes8(audited_slot.as_u64()));
    let digest = hash(&preimage);
    let bytes: [u8; 8] = digest
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .expect("sha256 digest is 32 bytes");
    u64::from_le_bytes(bytes).safe_rem(committee_count)
}

/// Return the prior slot range audited by a block at `state.slot()` (no missed-slot rollover).
pub fn get_block_audited_slot_range<E: EthSpec>(
    state: &BeaconState<E>,
    parent_slot: Slot,
    spec: &ChainSpec,
) -> Result<Vec<Slot>, BlockProcessingError> {
    let fork_epoch = spec
        .pq_das_fork_epoch
        .ok_or(BlockProcessingError::BeaconStateError(
            BeaconStateError::IncorrectStateVariant,
        ))?;
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch()).as_u64();
    let window_start = state
        .slot()
        .as_u64()
        .saturating_sub(spec.max_audited_slots_per_block);
    let start = std::cmp::max(fork_slot, std::cmp::max(parent_slot.as_u64(), window_start));
    let end = state.slot().as_u64();
    Ok((start..end).map(Slot::new).collect())
}

/// Record the secret VRF-audited committee for every prior slot audited by the current block.
pub fn record_audited_slots<E: EthSpec>(
    state: &mut BeaconState<E>,
    parent_slot: Slot,
    audit_seed: Hash256,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let current_epoch = state.current_epoch();
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let audited_range = get_block_audited_slot_range(state, parent_slot, spec)?;

    for audited_slot in audited_range {
        let att_epoch = audited_slot.epoch(E::slots_per_epoch());
        let committee_count = state.get_committee_count_at_slot(audited_slot)?;
        let committee_index =
            compute_audited_committee_index(audit_seed, audited_slot, committee_count)?;
        let slot_mod = audited_slot.as_usize().safe_rem(slots_per_epoch)?;
        let buf_index = if att_epoch == current_epoch {
            slots_per_epoch.safe_add(slot_mod)?
        } else {
            slot_mod
        };
        if let BeaconState::PqDas(pq_state) = state {
            let entry = pq_state
                .audited_slots
                .get_mut(buf_index)
                .ok_or(BeaconStateError::SlotOutOfBounds)?;
            *entry = AuditedSlot {
                slot: audited_slot,
                committee_index,
                committee_count,
                audited: true,
            };
        } else {
            return Err(BlockProcessingError::IncorrectStateType);
        }
    }
    Ok(())
}

/// Verify and apply the parent execution payload requests for a `pq_das` block.
pub fn process_parent_execution_payload_pq_das<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block: BeaconBlockRef<'_, E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid_parent_block_hash = block.body().execution_payload_bid()?.parent_block_hash;
    let parent_bid = state.latest_execution_payload_bid()?;
    let requests = block.body().parent_execution_requests_pq_das()?;

    if bid_parent_block_hash != parent_bid.block_hash {
        block_verify!(
            *requests == ExecutionRequestsPqDas::default(),
            BlockProcessingError::NonEmptyParentExecutionRequests
        );
        return Ok(());
    }

    let fork_epoch = spec
        .pq_das_fork_epoch
        .ok_or(BlockProcessingError::BeaconStateError(
            BeaconStateError::IncorrectStateVariant,
        ))?;
    let requests_root = if parent_bid.slot.epoch(E::slots_per_epoch()) < fork_epoch {
        block_verify!(
            requests.validator_pq_registrations.is_empty()
                && requests.builder_pq_registrations.is_empty(),
            BlockProcessingError::ExecutionRequestsRootMismatch {
                expected: parent_bid.execution_requests_root,
                found: requests.tree_hash_root(),
            }
        );
        ExecutionRequestsGloas::<E> {
            deposits: requests.deposits.clone(),
            withdrawals: requests.withdrawals.clone(),
            consolidations: requests.consolidations.clone(),
            builder_deposits: requests.builder_deposits.clone(),
            builder_exits: requests.builder_exits.clone(),
        }
        .tree_hash_root()
    } else {
        requests.tree_hash_root()
    };

    block_verify!(
        requests_root == parent_bid.execution_requests_root,
        BlockProcessingError::ExecutionRequestsRootMismatch {
            expected: parent_bid.execution_requests_root,
            found: requests_root,
        }
    );

    apply_parent_execution_payload_pq_das(state, requests, spec)
}

/// Apply all 7 execution request lists from a `pq_das` parent payload.
pub fn apply_parent_execution_payload_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &ExecutionRequestsPqDas<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let mut parent_bid = ParentBidFields::from_state(state)?;
    parent_bid.slot = state.latest_block_header().slot;

    verify_execution_request_list_lengths_pq_das(requests)?;
    settle_parent_builder_payment(state, &parent_bid)?;
    state.update_pubkey_cache()?;

    process_deposit_requests(state, &requests.deposits, spec)?;
    process_withdrawal_requests(state, &requests.withdrawals, spec)?;
    process_consolidation_requests(state, &requests.consolidations, spec)?;
    process_builder_deposit_requests_pq_das(state, &requests.builder_deposits, spec)?;
    process_builder_exit_requests(state, &requests.builder_exits, spec)?;
    process_validator_pq_registration_requests(state, &requests.validator_pq_registrations, spec)?;
    process_builder_pq_registration_requests(state, &requests.builder_pq_registrations, spec)?;

    finish_parent_execution_payload(state, &parent_bid)
}

pub fn verify_execution_request_list_lengths_pq_das<E: EthSpec>(
    requests: &ExecutionRequestsPqDas<E>,
) -> Result<(), BlockProcessingError> {
    let checks = [
        (
            "withdrawal_requests",
            requests.withdrawals.len(),
            E::MaxWithdrawalRequestsPerPayload::to_usize(),
        ),
        (
            "consolidation_requests",
            requests.consolidations.len(),
            E::MaxConsolidationRequestsPerPayload::to_usize(),
        ),
        (
            "builder_deposit_requests",
            requests.builder_deposits.len(),
            E::MaxBuilderDepositRequestsPerPayload::to_usize(),
        ),
        (
            "builder_exit_requests",
            requests.builder_exits.len(),
            E::MaxBuilderExitRequestsPerPayload::to_usize(),
        ),
        (
            "validator_pq_registration_requests",
            requests.validator_pq_registrations.len(),
            E::max_validator_pq_registration_requests_per_payload(),
        ),
        (
            "builder_pq_registration_requests",
            requests.builder_pq_registrations.len(),
            E::max_builder_pq_registration_requests_per_payload(),
        ),
    ];
    for (kind, length, max) in checks {
        block_verify!(
            length <= max,
            BlockProcessingError::OperationListTooLong { kind, length, max }
        );
    }
    Ok(())
}

/// Process builder deposit requests in `pq_das`, supporting both direct PQ-native
/// (`XMSS_DEPOSIT_PREFIX`) deposits and legacy BLS builder deposits/top-ups.
pub fn process_builder_deposit_requests_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[BuilderDepositRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        process_builder_deposit_request_pq_das(state, request, spec)?;
    }
    Ok(())
}

pub fn process_builder_deposit_request_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderDepositRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if !is_builder_withdrawal_credential(request.withdrawal_credentials, spec) {
        return Ok(());
    }

    let builder_index = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == request.pubkey);

    match builder_index {
        None => {
            if request.pubkey.serialize().starts_with(&XMSS_DEPOSIT_PREFIX) {
                let xmss_pubkey = Bytes40::from(pubkey_xmss_bytes(&request.pubkey).to_bytes());
                if xmss_pubkey == Bytes40::ZERO {
                    return Ok(());
                }
                if state
                    .builders()?
                    .iter()
                    .any(|builder| builder.pq_pubkey == xmss_pubkey)
                {
                    return Ok(());
                }
                let slot = state.slot();
                state.add_pq_das_builder_to_registry(
                    request.pubkey,
                    PAYLOAD_BUILDER_VERSION,
                    request.withdrawal_credentials,
                    request.amount,
                    slot,
                    xmss_pubkey,
                    Some(E::genesis_epoch()),
                    spec,
                )?;
            } else if request.is_valid_builder_deposit_signature(spec) {
                let slot = state.slot();
                state.add_builder_to_registry(
                    request.pubkey,
                    PAYLOAD_BUILDER_VERSION,
                    request.withdrawal_credentials,
                    request.amount,
                    slot,
                    spec,
                )?;
            }
        }
        Some(builder_index) => {
            let current_epoch = state.current_epoch();
            let builder = state
                .builders_mut()?
                .into_get_mut(builder_index)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;
            if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;
            }
            builder.balance.safe_add_assign(request.amount)?;
        }
    }
    Ok(())
}

/// Process EIP-8483 validator PQ registration requests (`0x05`, 148 bytes).
pub fn process_validator_pq_registration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[ValidatorPqRegistrationRequestPqDas],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        process_validator_pq_registration_request(state, request, spec)?;
    }
    Ok(())
}

pub fn process_validator_pq_registration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &ValidatorPqRegistrationRequestPqDas,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let Some(validator_index) = state
        .validators()
        .iter()
        .position(|v| v.pubkey == request.validator_pubkey)
    else {
        return Ok(());
    };

    let validator = state.get_validator(validator_index)?;
    if validator.pq_activation_epoch.is_some() {
        return Ok(());
    }
    if validator.exit_epoch != spec.far_future_epoch {
        return Ok(());
    }
    if validator.get_execution_withdrawal_address(spec) != Some(request.source_address) {
        return Ok(());
    }

    let pq_data: &[u8] = &request.pq_data;
    let xmss_pubkey = Bytes40::from_slice(&pq_data[..40]);
    let vrf_root = VrfRoot::from_slice(&pq_data[40..80]);
    if xmss_pubkey == Bytes40::ZERO || vrf_root == VrfRoot::ZERO {
        return Ok(());
    }
    if state.validators().iter().any(|v| v.pq_pubkey == xmss_pubkey) {
        return Ok(());
    }

    let activation_epoch = state
        .current_epoch()
        .safe_add(spec.pq_activation_delay_epochs)?;
    let validator = state.get_validator_mut(validator_index)?;
    validator.pq_pubkey = xmss_pubkey;
    validator.vrf_root = vrf_root;
    validator.pq_activation_epoch = Some(activation_epoch);
    Ok(())
}

/// Process EIP-8483 builder PQ registration requests (`0x06`, 108 bytes).
pub fn process_builder_pq_registration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[BuilderPqRegistrationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        process_builder_pq_registration_request(state, request, spec)?;
    }
    Ok(())
}

pub fn process_builder_pq_registration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderPqRegistrationRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let Some(builder_index) = state
        .builders()?
        .iter()
        .position(|b| b.pubkey == request.builder_pubkey)
    else {
        return Ok(());
    };

    let builder = state.get_builder(builder_index as u64)?;
    if builder.pq_activation_epoch.is_some() {
        return Ok(());
    }
    if builder.withdrawable_epoch != spec.far_future_epoch {
        return Ok(());
    }
    if builder.execution_address != request.source_address {
        return Ok(());
    }

    let xmss_pubkey = request.pq_data;
    if xmss_pubkey == Bytes40::ZERO {
        return Ok(());
    }
    if state
        .builders()?
        .iter()
        .any(|b| b.pq_pubkey == xmss_pubkey)
    {
        return Ok(());
    }

    let activation_epoch = state
        .current_epoch()
        .safe_add(spec.pq_activation_delay_epochs)?;
    let builder = state
        .builders_mut()?
        .into_get_mut(builder_index)
        .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;
    builder.pq_pubkey = xmss_pubkey;
    builder.pq_activation_epoch = Some(activation_epoch);
    Ok(())
}

/// Process a `pq_das` execution payload bid (0-byte self-build, dual-mode external builder).
pub fn process_execution_payload_bid_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    signed_bid: &SignedExecutionPayloadBidPqDas<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid = &signed_bid.message;

    if bid.builder_index == BUILDER_INDEX_SELF_BUILD {
        block_verify!(
            bid.value == 0,
            ExecutionPayloadBidInvalid::SelfBuildNonZeroAmount.into()
        );
        block_verify!(
            signed_bid.signature.is_empty(),
            ExecutionPayloadBidInvalid::BadSignature.into()
        );
    } else {
        verify_bid_builder(state, bid, spec)?;

        if verify_signatures.is_true() {
            let current_epoch = state.current_epoch();
            let domain = spec.get_domain(
                current_epoch,
                Domain::BeaconBuilder,
                &state.fork(),
                state.genesis_validators_root(),
            );
            let signing_root = bid.signing_root(domain);
            block_verify!(
                verify_builder_signature_pq_das(
                    state,
                    bid.builder_index,
                    current_epoch,
                    signing_root,
                    &signed_bid.signature,
                )?,
                ExecutionPayloadBidInvalid::BadSignature.into()
            );
        }
    }

    apply_execution_payload_bid(state, bid, spec)
}

/// Process all `pq_das` block operations.
pub fn process_operations_pq_das<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    verify_operation_list_lengths(block_body)?;
    verify_signature_counts_pq_das(block_body, spec)?;

    let parent_slot = parent_slot.ok_or(BlockProcessingError::BeaconStateError(
        BeaconStateError::MissingParentSlot,
    ))?;

    process_proposer_slashings_pq_das(
        state,
        block_body.proposer_slashings_pq_das()?,
        verify_signatures,
        ctxt,
        spec,
    )?;
    process_attester_slashings(
        state,
        block_body.attester_slashings(),
        verify_signatures,
        ctxt,
        spec,
    )?;
    process_attestations_pq_das(
        state,
        block_body.attestations_pq_das()?,
        verify_signatures,
        parent_slot,
        ctxt,
        spec,
    )?;
    process_exits_pq_das(
        state,
        block_body.voluntary_exits_pq_das()?,
        verify_signatures,
        spec,
    )?;
    process_bls_to_execution_changes(
        state,
        &block_body.bls_to_execution_changes()?.to_cow_slice(),
        verify_signatures,
        spec,
    )?;

    Ok(())
}

/// Verify a `pq_das` proposer slashing (dual-mode BLS/leanXMSS headers).
pub fn verify_proposer_slashing_pq_das<E: EthSpec>(
    proposer_slashing: &ProposerSlashingPqDas,
    state: &BeaconState<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockOperationError<super::errors::ProposerSlashingInvalid>> {
    verify_slashable_headers(
        &proposer_slashing.signed_header_1.message,
        &proposer_slashing.signed_header_2.message,
        state,
    )?;

    if verify_signatures.is_true() {
        let proposer_index = proposer_slashing.proposer_index() as usize;
        for (i, signed_header) in [
            &proposer_slashing.signed_header_1,
            &proposer_slashing.signed_header_2,
        ]
        .into_iter()
        .enumerate()
        {
            let epoch = signed_header.message.slot.epoch(E::slots_per_epoch());
            let domain = spec.get_domain(
                epoch,
                Domain::BeaconProposer,
                &state.fork(),
                state.genesis_validators_root(),
            );
            let signing_root = signed_header.message.signing_root(domain);
            let valid = verify_validator_signature_pq_das(
                state,
                proposer_index,
                epoch,
                signing_root,
                &signed_header.signature,
            )?;
            if i == 0 {
                verify!(
                    valid,
                    super::errors::ProposerSlashingInvalid::BadProposal1Signature
                );
            } else {
                verify!(
                    valid,
                    super::errors::ProposerSlashingInvalid::BadProposal2Signature
                );
            }
        }
    }

    Ok(())
}

pub fn process_proposer_slashings_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    proposer_slashings: &[ProposerSlashingPqDas],
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    state.build_slashings_cache()?;

    proposer_slashings
        .iter()
        .enumerate()
        .try_for_each(|(i, proposer_slashing)| {
            verify_proposer_slashing_pq_das(proposer_slashing, state, verify_signatures, spec)
                .map_err(|e| e.into_with_index(i))?;

            slash_validator(
                state,
                proposer_slashing.proposer_index() as usize,
                None,
                ctxt,
                spec,
            )?;
            Ok(())
        })
}

/// Verify a `pq_das` voluntary exit (dual-mode domain separation).
pub fn verify_exit_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    current_epoch: Option<Epoch>,
    signed_exit: &SignedVoluntaryExitPqDas,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockOperationError<ExitInvalid>> {
    let current_epoch = current_epoch.unwrap_or(state.current_epoch());
    let exit = &signed_exit.message;

    let validator = state
        .validators()
        .get(exit.validator_index as usize)
        .ok_or_else(|| BlockOperationError::invalid(ExitInvalid::ValidatorUnknown(exit.validator_index)))?;

    verify!(
        validator.is_active_at(current_epoch),
        ExitInvalid::NotActive(exit.validator_index)
    );
    verify!(
        validator.exit_epoch == spec.far_future_epoch,
        ExitInvalid::AlreadyExited(exit.validator_index)
    );
    verify!(
        current_epoch >= exit.epoch,
        ExitInvalid::FutureEpoch {
            state: current_epoch,
            exit: exit.epoch,
        }
    );
    let earliest_exit_epoch = validator
        .activation_epoch
        .safe_add(spec.shard_committee_period)?;
    verify!(
        current_epoch >= earliest_exit_epoch,
        ExitInvalid::TooYoungToExit {
            current_epoch,
            earliest_exit_epoch,
        }
    );
    if let Ok(pending_balance_to_withdraw) =
        state.get_pending_balance_to_withdraw(exit.validator_index as usize)
    {
        verify!(
            pending_balance_to_withdraw == 0,
            ExitInvalid::PendingWithdrawalInQueue(exit.validator_index)
        );
    }

    if verify_signatures.is_true() {
        verify!(
            verify_voluntary_exit_signature_pq_das(state, signed_exit, spec)?,
            ExitInvalid::BadSignature
        );
    }

    Ok(())
}

pub fn process_exits_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    voluntary_exits: &[SignedVoluntaryExitPqDas],
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for (i, exit) in voluntary_exits.iter().enumerate() {
        verify_exit_pq_das(state, Some(state.current_epoch()), exit, verify_signatures, spec)
            .map_err(|e| e.into_with_index(i))?;
        initiate_validator_exit(state, exit.message.validator_index as usize, spec)?;
    }
    Ok(())
}

/// Compute participation flag indices for a `pq_das` attestation within its FFG round context.
pub fn get_attestation_participation_flag_indices_pq_das<E: EthSpec>(
    state: &BeaconState<E>,
    data: &AttestationData,
    inclusion_delay: u64,
    parent_slot: Slot,
    spec: &ChainSpec,
) -> Result<SmallVec<[usize; NUM_FLAG_INDICES]>, BeaconStateError> {
    let BeaconState::PqDas(pq_state) = state else {
        return Err(BeaconStateError::IncorrectStateVariant);
    };
    let att_epoch = data.slot.epoch(E::slots_per_epoch());
    let (justified_checkpoint, round_target_root) =
        if att_epoch >= pq_state.current_round_start_epoch {
            if data.target.epoch != pq_state.current_round_start_epoch {
                return Err(BeaconStateError::EpochOutOfBounds);
            }
            (
                pq_state.current_justified_checkpoint,
                pq_state.current_round_target_root,
            )
        } else {
            if pq_state.current_ffg_round <= 1
                || data.target.epoch != pq_state.previous_round_start_epoch
            {
                return Err(BeaconStateError::EpochOutOfBounds);
            }
            (
                pq_state.previous_justified_checkpoint,
                pq_state.previous_round_target_root,
            )
        };

    let is_matching_source = data.source == justified_checkpoint;
    if !is_matching_source {
        return Err(BeaconStateError::IncorrectAttestationSource);
    }

    let is_matching_target = is_matching_source && data.target.root == round_target_root;

    let payload_matches = if state.is_attestation_same_slot(data)? {
        if data.index != 0 {
            return Err(BeaconStateError::BadOverloadedDataIndex(data.index));
        }
        true
    } else {
        let slot_index = parent_slot
            .as_usize()
            .safe_rem(E::slots_per_historical_root())?;
        let payload_index = state
            .execution_payload_availability()?
            .get(slot_index)
            .map(|avail| if avail { 1 } else { 0 })
            .map_err(|_| BeaconStateError::InvalidExecutionPayloadAvailabilityIndex(slot_index))?;
        data.index == payload_index
    };

    let is_matching_head = is_matching_target
        && data.beacon_block_root == *state.get_block_root(data.slot)?
        && payload_matches;

    let mut flags = SmallVec::new();
    if is_matching_source && inclusion_delay <= E::slots_per_epoch().integer_sqrt() {
        flags.push(TIMELY_SOURCE_FLAG_INDEX);
    }
    if is_matching_target {
        flags.push(TIMELY_TARGET_FLAG_INDEX);
    }
    if is_matching_head && inclusion_delay == spec.min_attestation_inclusion_delay {
        flags.push(TIMELY_HEAD_FLAG_INDEX);
    }
    Ok(flags)
}

/// Process all attestations in a `pq_das` block body.
pub fn process_attestations_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    attestations: &[AttestationPqDas<E>],
    verify_signatures: VerifySignatures,
    parent_slot: Slot,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    attestations.iter().enumerate().try_for_each(|(i, att)| {
        process_attestation_pq_das(state, att, i, verify_signatures, parent_slot, ctxt, spec)
    })
}

pub fn process_attestation_pq_das<E: EthSpec>(
    state: &mut BeaconState<E>,
    attestation: &AttestationPqDas<E>,
    att_index: usize,
    verify_signatures: VerifySignatures,
    parent_slot: Slot,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let data = &attestation.data;
    let att_epoch = data.slot.epoch(E::slots_per_epoch());
    let current_epoch = state.current_epoch();
    let previous_epoch = state.previous_epoch();
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let proposer_index = ctxt.get_proposer_index(state, spec)?;

    // Strict anti-shirking bound: ONLY slots audited by THIS block are eligible.
    let audited_range = get_block_audited_slot_range(state, parent_slot, spec)?;
    if !audited_range.contains(&data.slot) {
        return Err(
            BlockOperationError::invalid(AttestationInvalid::NotAuditedSlot { slot: data.slot })
                .into_with_index(att_index),
        );
    }

    let slot_mod = data.slot.as_usize().safe_rem(slots_per_epoch)?;
    let buf_index = if att_epoch == current_epoch {
        slots_per_epoch.safe_add(slot_mod)?
    } else {
        slot_mod
    };
    let audit_entry = match state {
        BeaconState::PqDas(pq_state) => pq_state
            .audited_slots
            .get(buf_index)
            .cloned()
            .ok_or(BeaconStateError::SlotOutOfBounds)?,
        _ => return Err(BlockProcessingError::IncorrectStateType),
    };
    if !audit_entry.audited || audit_entry.slot != data.slot {
        return Err(
            BlockOperationError::invalid(AttestationInvalid::NotAuditedSlot { slot: data.slot })
                .into_with_index(att_index),
        );
    }

    // Strictly one committee: the secret VRF-audited committee for `data.slot`.
    let committee_indices =
        attesting_indices_pq_das::get_committee_indices::<E>(&attestation.committee_bits);
    if committee_indices.as_slice() != [audit_entry.committee_index] {
        return Err(BlockOperationError::invalid(
            AttestationInvalid::NotAuditedCommittee {
                expected: audit_entry.committee_index,
                found: committee_indices,
            },
        )
        .into_with_index(att_index));
    }

    let committee_len = state
        .get_beacon_committee(data.slot, audit_entry.committee_index)?
        .committee
        .len();
    if attestation.aggregation_bits.len() != committee_len {
        return Err(BlockOperationError::invalid(
            AttestationInvalid::BadAggregationBitfieldLength {
                committee_len,
                bitfield_len: attestation.aggregation_bits.len(),
            },
        )
        .into_with_index(att_index));
    }
    if attestation.aggregation_bits.num_set_bits() == 0 {
        return Err(
            BlockOperationError::invalid(AttestationInvalid::EmptyAggregationBits)
                .into_with_index(att_index),
        );
    }
    if data.index >= 2 {
        return Err(
            BlockOperationError::invalid(AttestationInvalid::BadOverloadedDataIndex)
                .into_with_index(att_index),
        );
    }

    let inclusion_delay = state.slot().safe_sub(data.slot)?.as_u64();
    let participation_flag_indices =
        get_attestation_participation_flag_indices_pq_das(state, data, inclusion_delay, parent_slot, spec)?;

    // Validate FFG round target/source and individual unaggregated signatures.
    let indexed_att = ctxt
        .get_indexed_attestation(state, AttestationRef::PqDas(attestation))
        .map_err(|e| e.into_with_index(att_index))?;
    is_valid_indexed_attestation(state, indexed_att, verify_signatures, spec)
        .map_err(|e| BlockOperationError::<AttestationInvalid>::from(e).into_with_index(att_index))?;
    let attesting_indices: Vec<usize> = indexed_att
        .attesting_indices_iter()
        .map(|&idx| idx as usize)
        .collect();

    let payment_slot_idx = buf_index;
    let payment_withdrawal_amount = state
        .builder_pending_payments()?
        .get(payment_slot_idx)
        .ok_or(BlockProcessingError::BuilderPaymentIndexOutOfBounds(
            payment_slot_idx,
        ))?
        .withdrawal
        .amount;

    let is_same_slot = state.is_attestation_same_slot(data)?;
    let s_mult = audit_entry.committee_count;
    let pq_bonus_bps = get_pq_reward_bonus_bps(state, att_epoch, spec)?;
    let current_round_start_epoch = match state {
        BeaconState::PqDas(pq_state) => pq_state.current_round_start_epoch,
        _ => return Err(BlockProcessingError::IncorrectStateType),
    };
    let updates_current_round = att_epoch >= current_round_start_epoch;
    let sets_timely_target = participation_flag_indices.contains(&TIMELY_TARGET_FLAG_INDEX);

    let mut proposer_reward_numerator = 0u64;
    for index in attesting_indices {
        let validator_effective_balance = state.epoch_cache().get_effective_balance(index)?;
        let validator_slashed = state.slashings_cache().is_slashed(index);
        let is_pq = state.get_validator(index)?.is_pq_validator(att_epoch);

        let mut attester_base = state.get_base_reward(index)?.safe_mul(s_mult)?;
        if is_pq {
            attester_base = apply_pq_bonus(attester_base, pq_bonus_bps)?;
        }

        let had_no_participation = state
            .get_epoch_participation_mut(att_epoch, previous_epoch, current_epoch)?
            .get(index)
            .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
            .into_u8()
            == 0;
        let mut will_set_new_flag = false;

        for (flag_index, &weight) in PARTICIPATION_FLAG_WEIGHTS_PQ_DAS.iter().enumerate() {
            if participation_flag_indices.contains(&flag_index) {
                let mut epoch_participation =
                    state.get_epoch_participation_mut(att_epoch, previous_epoch, current_epoch)?;
                let validator_participation = epoch_participation
                    .get_mut(index)
                    .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?;
                if !validator_participation.has_flag(flag_index)? {
                    validator_participation.add_flag(flag_index)?;
                    proposer_reward_numerator
                        .safe_add_assign(attester_base.safe_mul(weight)?)?;
                    will_set_new_flag = true;

                    update_progressive_balances_on_attestation(
                        state,
                        att_epoch,
                        flag_index,
                        validator_effective_balance,
                        validator_slashed,
                        true,
                    )?;
                }
            }
        }

        if sets_timely_target {
            if let BeaconState::PqDas(pq_state) = state {
                let round_votes = if updates_current_round {
                    &mut pq_state.current_round_target_votes
                } else {
                    &mut pq_state.previous_round_target_votes
                };
                round_votes
                    .set(index, true)
                    .map_err(BlockProcessingError::BitfieldError)?;
            }
        }

        if will_set_new_flag
            && had_no_participation
            && is_same_slot
            && payment_withdrawal_amount > 0
        {
            let payment = state
                .builder_pending_payments_mut()?
                .get_mut(payment_slot_idx)
                .ok_or(BlockProcessingError::BuilderPaymentIndexOutOfBounds(
                    payment_slot_idx,
                ))?;
            payment
                .weight
                .safe_add_assign(validator_effective_balance)?;
        }
    }

    let proposer_reward_denominator = WEIGHT_DENOMINATOR
        .safe_sub(PROPOSER_WEIGHT)?
        .safe_mul(WEIGHT_DENOMINATOR)?
        .safe_div(PROPOSER_WEIGHT)?;
    let proposer_reward = proposer_reward_numerator.safe_div(proposer_reward_denominator)?;
    increase_balance(state, proposer_index as usize, proposer_reward)?;

    Ok(())
}

/// Helper to decode a `ConsensusSignature` into an owned `(PublicKey, Hash256, BlsSignature)`
/// tuple for batch verification in `BlockSignatureVerifier`.
pub(super) fn bls_check_for_validator<E: EthSpec>(
    state: &BeaconState<E>,
    validator_index: usize,
    signing_root: Hash256,
    signature: &ConsensusSignature,
) -> Result<Option<(bls::PublicKey, Hash256, BlsSignature)>, BeaconStateError> {
    let validator = state.get_validator(validator_index)?;
    let (Some(sig), Ok(pk)) = (signature.as_bls(), validator.pubkey.decompress()) else {
        return Ok(None);
    };
    Ok(Some((pk, signing_root, sig)))
}

/// Helper to decode a builder `ConsensusSignature` into an owned BLS tuple.
pub(super) fn bls_check_for_builder<E: EthSpec>(
    state: &BeaconState<E>,
    builder_index: BuilderIndex,
    signing_root: Hash256,
    signature: &ConsensusSignature,
) -> Result<Option<(bls::PublicKey, Hash256, BlsSignature)>, BeaconStateError> {
    let builder = state.get_builder(builder_index)?;
    let (Some(sig), Ok(pk)) = (signature.as_bls(), builder.pubkey.decompress()) else {
        return Ok(None);
    };
    Ok(Some((pk, signing_root, sig)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlockSignatureStrategy, VerifyBlockRoot,
        common::update_progressive_balances_cache::initialize_progressive_balances_cache,
        epoch_cache::initialize_epoch_cache,
        per_block_processing,
        per_block_processing::errors::{AttesterSlashingInvalid, BlockOperationError},
        per_block_processing::verify_attester_slashing::{
            verify_attester_slashing, verify_attester_slashing_pq_das_serially,
        },
        per_slot_processing,
        upgrade::upgrade_to_pq_das,
    };
    use bls::Keypair;
    use ssz::{Decode, ProgressiveBitList};
    use ssz_types::{BitVector, FixedVector, ProgressiveVariableList};
    use types::{
        Address, AttestationPqDas, AttesterSlashingPqDas, AttesterSlashingRef, BeaconBlock,
        BeaconBlockBodyPqDas, BeaconBlockHeader, BeaconBlockPqDas, Checkpoint, ConsensusSignatures,
        Deposit, DepositData, Eth1Data, ExecutionBlockHash, ExecutionPayloadBid,
        ExecutionPayloadEnvelopePqDas, ExecutionRequestsGloas,
        ExecutionRequestsPqDas, ForkName, MainnetEthSpec, MinimalEthSpec,
        ProgressiveKzgCommitments, SignedBeaconBlockHeaderPqDas,
        SignedExecutionPayloadBidPqDas, SignedExecutionPayloadEnvelope,
        SignedExecutionPayloadEnvelopePqDas, VoluntaryExit, VrfProof,
        consts::pq_das::XMSS_SIGNATURE_SIZE, test_utils::generate_deterministic_keypairs,
        xmss_sign,
    };
    use xmss::XmssSecretKey;

    type E = MinimalEthSpec;
    const ETH: u64 = 1_000_000_000;

    fn eth1_creds(byte: u8) -> (Hash256, Address) {
        let addr = Address::repeat_byte(byte);
        let mut creds = [0u8; 32];
        creds[0] = 0x01;
        creds[12..].copy_from_slice(addr.as_slice());
        (Hash256::from(creds), addr)
    }

    fn pq_das_spec(fork_epoch: u64) -> ChainSpec {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_das_fork_epoch = Some(Epoch::new(fork_epoch));
        spec
    }

    fn make_gloas_state(num_validators: usize, spec: &ChainSpec) -> (BeaconState<E>, Vec<Keypair>) {
        let keypairs = generate_deterministic_keypairs(num_validators);
        let mut deposit_tree =
            crate::common::DepositDataTree::create(&[], 0, types::DEPOSIT_TREE_DEPTH);
        let mut deposits = Vec::with_capacity(num_validators);
        for (i, kp) in keypairs.iter().enumerate() {
            let (creds, _) = eth1_creds((i as u8).wrapping_add(1));
            let mut data = DepositData {
                pubkey: kp.pk.compress(),
                withdrawal_credentials: creds,
                amount: 32 * ETH,
                signature: bls::SignatureBytes::empty(),
            };
            data.signature = data.create_signature(&kp.sk, spec);
            deposit_tree.push_leaf(data.tree_hash_root()).unwrap();
            let (_, proof) = deposit_tree.generate_proof(i).unwrap();
            deposits.push(Deposit {
                proof: FixedVector::new(proof).unwrap(),
                data,
            });
        }

        let state = crate::genesis::initialize_beacon_state_from_eth1::<E>(
            Hash256::repeat_byte(0xaa),
            0,
            deposits,
            None,
            spec,
        )
        .unwrap();
        (state, keypairs)
    }

    fn make_pq_das_state(
        num_validators: usize,
        fork_epoch: u64,
    ) -> (BeaconState<E>, Vec<Keypair>, ChainSpec) {
        let spec = pq_das_spec(fork_epoch);
        let (mut state, keypairs) = make_gloas_state(num_validators, &spec);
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
        assert_eq!(state.fork_name_unchecked(), ForkName::PqDas);
        (state, keypairs, spec)
    }

    fn sign_randao_bls(state: &BeaconState<E>, kp: &Keypair, spec: &ChainSpec) -> RandaoRevealPqDas {
        let epoch = state.current_epoch();
        let domain = spec.get_domain(
            epoch,
            Domain::Randao,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let sig = kp.sk.sign(epoch.signing_root(domain));
        RandaoRevealPqDas::from_bls(&sig)
    }

    fn sign_randao_vrf(slot: Slot, vrf_key: &lean_vrf::VrfKey) -> RandaoRevealPqDas {
        let values = vrf_key.proof(slot.as_u64() as u32).unwrap();
        let proof = VrfProof::from_ssz_bytes(values.as_flattened()).unwrap();
        RandaoRevealPqDas::from_vrf(&proof)
    }

    fn make_self_build_bid(state: &BeaconState<E>) -> SignedExecutionPayloadBidPqDas<E> {
        let parent_hash = *state.latest_block_hash().unwrap();
        let mut block_hash_bytes = parent_hash.0;
        block_hash_bytes.0[0] ^= 0xff;
        let bid = ExecutionPayloadBid {
            parent_block_hash: parent_hash,
            parent_block_root: *state.get_block_root(state.slot() - 1).unwrap(),
            block_hash: ExecutionBlockHash(block_hash_bytes),
            prev_randao: *state.get_randao_mix(state.current_epoch()).unwrap(),
            fee_recipient: Address::ZERO,
            gas_limit: 30_000_000,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot: state.slot(),
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: ProgressiveKzgCommitments::<E>::default(),
            execution_requests_root: ExecutionRequestsPqDas::<E>::default().tree_hash_root(),
        };
        SignedExecutionPayloadBidPqDas {
            message: bid,
            signature: ConsensusSignature::empty(),
        }
    }

    fn sign_block_pq_das(
        state: &BeaconState<E>,
        block: BeaconBlock<E>,
        bls_kp: &Keypair,
        xmss_sk: Option<&XmssSecretKey>,
        leaf_index: u32,
        spec: &ChainSpec,
    ) -> SignedBeaconBlock<E> {
        let epoch = block.slot().epoch(E::slots_per_epoch());
        let domain = spec.get_domain(
            epoch,
            Domain::BeaconProposer,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signing_root = block.signing_root(domain);
        let sig = if let Some(sk) = xmss_sk {
            ConsensusSignature::from_xmss(&xmss_sign(sk, signing_root, leaf_index).unwrap())
        } else {
            ConsensusSignature::from_bls(&bls_kp.sk.sign(signing_root))
        };
        SignedBeaconBlock::from_block_pq_das(block, sig).unwrap()
    }

    #[test]
    fn dynamic_committee_count_per_slot() {
        let min_spec = E::default_spec();
        assert_eq!(E::get_committee_count_per_slot_pq_das(1, &min_spec).unwrap(), 1);
        assert_eq!(E::get_committee_count_per_slot_pq_das(32, &min_spec).unwrap(), 1);
        assert_eq!(E::get_committee_count_per_slot_pq_das(33, &min_spec).unwrap(), 2);
        assert_eq!(E::get_committee_count_per_slot_pq_das(64, &min_spec).unwrap(), 2);
        assert_eq!(E::get_committee_count_per_slot_pq_das(2048, &min_spec).unwrap(), 64);
        assert_eq!(E::get_committee_count_per_slot_pq_das(10_000, &min_spec).unwrap(), 64);

        let main_spec = MainnetEthSpec::default_spec();
        assert_eq!(
            MainnetEthSpec::get_committee_count_per_slot_pq_das(1, &main_spec).unwrap(),
            1
        );
        assert_eq!(
            MainnetEthSpec::get_committee_count_per_slot_pq_das(8192, &main_spec).unwrap(),
            1
        );
        assert_eq!(
            MainnetEthSpec::get_committee_count_per_slot_pq_das(8193, &main_spec).unwrap(),
            2
        );
        assert_eq!(
            MainnetEthSpec::get_committee_count_per_slot_pq_das(16384, &main_spec).unwrap(),
            2
        );
        assert_eq!(
            MainnetEthSpec::get_committee_count_per_slot_pq_das(3_000_000, &main_spec).unwrap(),
            256
        );
    }

    #[test]
    fn upgrade_to_pq_das_and_per_slot_target_root() {
        let spec = pq_das_spec(1);
        let (mut gloas_state, _) = make_gloas_state(64, &spec);
        let lookahead_before = gloas_state.proposer_lookahead().unwrap().clone();
        let prev_ptc_prefix: Vec<u64> = gloas_state
            .ptc_window_gloas()
            .unwrap()
            .get(0)
            .unwrap()
            .iter()
            .take(E::ptc_size_pq_das())
            .copied()
            .collect();

        *gloas_state.slot_mut() = Epoch::new(1).start_slot(E::slots_per_epoch());
        gloas_state.fork_mut().epoch = Epoch::new(0);
        upgrade_to_pq_das(&mut gloas_state, &spec).unwrap();
        let BeaconState::PqDas(pq) = &gloas_state else {
            panic!("expected PqDas state");
        };
        assert_eq!(pq.current_ffg_round, 1);
        assert_eq!(pq.previous_round_start_epoch, Epoch::new(0));
        assert_eq!(pq.current_round_start_epoch, Epoch::new(1));
        assert_eq!(pq.previous_justified_round, 0);
        assert_eq!(pq.current_justified_round, 0);
        assert_eq!(pq.finalized_round, 0);
        assert_eq!(pq.audited_slots.len(), E::audited_slots_length());
        assert!(pq.audited_slots.iter().all(|a| !a.audited && a.committee_count == 1));
        assert_eq!(pq.previous_round_target_votes.len(), 64);
        assert_eq!(pq.current_round_target_votes.len(), 64);
        assert!(pq.previous_round_target_votes.is_zero());
        assert!(pq.current_round_target_votes.is_zero());
        assert!(pq.justification_bits.is_zero());
        assert!(pq.current_epoch_participation.iter().all(|p| p.into_u8() == 0));
        assert!(pq.previous_epoch_participation.iter().all(|p| p.into_u8() == 0));
        assert_eq!(pq.proposer_lookahead, lookahead_before);
        let upgraded_prev_ptc: Vec<u64> = pq.ptc_window.get(0).unwrap().iter().copied().collect();
        assert_eq!(upgraded_prev_ptc, prev_ptc_prefix);
        assert_eq!(pq.ptc_window.get(E::slots_per_epoch() as usize).unwrap().len(), E::ptc_size_pq_das());

        // Advance past slot 0 of round start epoch -> captures current_round_target_root.
        gloas_state.build_caches(&spec).unwrap();
        per_slot_processing(
            &mut gloas_state,
            None,
            crate::GloasVerificationContext::FullVerification,
            &spec,
        )
        .unwrap();
        let expected_root = *gloas_state
            .get_block_root(Epoch::new(1).start_slot(E::slots_per_epoch()))
            .unwrap();
        let BeaconState::PqDas(pq) = &gloas_state else {
            unreachable!()
        };
        assert_eq!(pq.current_round_target_root, expected_root);
        assert_ne!(pq.current_round_target_root, Hash256::ZERO);
    }

    #[test]
    fn eip8483_registration_and_two_epoch_cutover_validator_and_builder() {
        let (mut state, keypairs, spec) = make_pq_das_state(32, 1);
        let builder_kp = generate_deterministic_keypairs(33).pop().unwrap();
        let (_, builder_addr) = eth1_creds(0xbb);
        let mut builder_creds = [0u8; 32];
        builder_creds[0] = spec.builder_withdrawal_prefix_byte;
        builder_creds[12..].copy_from_slice(builder_addr.as_slice());
        state
            .add_builder_to_registry(
                builder_kp.pk.compress(),
                PAYLOAD_BUILDER_VERSION,
                Hash256::from(builder_creds),
                100 * ETH,
                state.slot(),
                &spec,
            )
            .unwrap();

        let xmss_sk = XmssSecretKey::from_seed_pruned(&[7; 32], 0..=15).unwrap();
        let xmss_pk = xmss_sk.public_key();
        let builder_xmss_sk = XmssSecretKey::from_seed_pruned(&[8; 32], 0..=15).unwrap();
        let builder_xmss_pk = builder_xmss_sk.public_key();
        let vrf_key = lean_vrf::VrfKey::pruned([9; 32], 0..=63).unwrap();
        let vrf_root = VrfRoot::from(vrf_key.root());

        let mut pq_data = vec![0u8; 80];
        pq_data[..40].copy_from_slice(xmss_pk.as_bytes());
        pq_data[40..80].copy_from_slice(vrf_root.as_slice());
        let pq_data = FixedVector::new(pq_data).unwrap();
        let (_, val0_addr) = eth1_creds(1);

        // Wrong source address ignored.
        let bad_val_req = ValidatorPqRegistrationRequestPqDas {
            source_address: Address::repeat_byte(0xff),
            validator_pubkey: keypairs[0].pk.compress(),
            pq_data: pq_data.clone(),
        };
        process_validator_pq_registration_request(&mut state, &bad_val_req, &spec).unwrap();
        assert_eq!(state.get_validator(0).unwrap().pq_activation_epoch, None);

        // Zero xmss_pubkey / zero vrf_root ignored.
        let zero_req = ValidatorPqRegistrationRequestPqDas {
            source_address: val0_addr,
            validator_pubkey: keypairs[0].pk.compress(),
            pq_data: FixedVector::from_elem(0),
        };
        process_validator_pq_registration_request(&mut state, &zero_req, &spec).unwrap();
        assert_eq!(state.get_validator(0).unwrap().pq_activation_epoch, None);

        // Valid validator registration schedules cutover at epoch 1 + 2 = 3.
        let val_req = ValidatorPqRegistrationRequestPqDas {
            source_address: val0_addr,
            validator_pubkey: keypairs[0].pk.compress(),
            pq_data: pq_data.clone(),
        };
        process_validator_pq_registration_request(&mut state, &val_req, &spec).unwrap();
        assert_eq!(
            state.get_validator(0).unwrap().pq_activation_epoch,
            Some(Epoch::new(3))
        );

        // Duplicate xmss_pubkey for another validator ignored.
        let (_, val1_addr) = eth1_creds(2);
        let dup_req = ValidatorPqRegistrationRequestPqDas {
            source_address: val1_addr,
            validator_pubkey: keypairs[1].pk.compress(),
            pq_data,
        };
        process_validator_pq_registration_request(&mut state, &dup_req, &spec).unwrap();
        assert_eq!(state.get_validator(1).unwrap().pq_activation_epoch, None);

        // Valid builder registration schedules cutover at epoch 3.
        let bad_b_req = BuilderPqRegistrationRequest {
            source_address: Address::repeat_byte(0xee),
            builder_pubkey: builder_kp.pk.compress(),
            pq_data: Bytes40::from(builder_xmss_pk.to_bytes()),
        };
        process_builder_pq_registration_request(&mut state, &bad_b_req, &spec).unwrap();
        assert_eq!(state.get_builder(0).unwrap().pq_activation_epoch, None);

        let b_req = BuilderPqRegistrationRequest {
            source_address: builder_addr,
            builder_pubkey: builder_kp.pk.compress(),
            pq_data: Bytes40::from(builder_xmss_pk.to_bytes()),
        };
        process_builder_pq_registration_request(&mut state, &b_req, &spec).unwrap();
        assert_eq!(
            state.get_builder(0).unwrap().pq_activation_epoch,
            Some(Epoch::new(3))
        );

        // At epoch 2 (before cutover): BLS accepted, XMSS rejected.
        *state.slot_mut() = Epoch::new(2).start_slot(E::slots_per_epoch());
        let capella_domain = spec.compute_domain(
            Domain::VoluntaryExit,
            spec.capella_fork_version,
            state.genesis_validators_root(),
        );
        let pq_exit_domain = spec.compute_domain(
            Domain::VoluntaryExit,
            spec.pq_das_fork_version,
            state.genesis_validators_root(),
        );
        let exit = VoluntaryExit {
            epoch: Epoch::new(2),
            validator_index: 0,
        };
        let bls_exit = SignedVoluntaryExitPqDas {
            message: exit.clone(),
            signature: ConsensusSignature::from_bls(&keypairs[0].sk.sign(exit.signing_root(capella_domain))),
        };
        let xmss_exit = SignedVoluntaryExitPqDas {
            message: exit.clone(),
            signature: ConsensusSignature::from_xmss(
                &xmss_sign(&xmss_sk, exit.signing_root(pq_exit_domain), 0).unwrap(),
            ),
        };
        assert!(verify_voluntary_exit_signature_pq_das(&state, &bls_exit, &spec).unwrap());
        assert!(!verify_voluntary_exit_signature_pq_das(&state, &xmss_exit, &spec).unwrap());

        // Bid at epoch 2: BLS accepted, XMSS rejected.
        let bid = make_self_build_bid(&state).message;
        let mut ext_bid = bid.clone();
        ext_bid.builder_index = 0;
        let bid_domain = spec.get_domain(
            Epoch::new(2),
            Domain::BeaconBuilder,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let bid_root = ext_bid.signing_root(bid_domain);
        let bls_bid_sig = ConsensusSignature::from_bls(&builder_kp.sk.sign(bid_root));
        let xmss_bid_sig =
            ConsensusSignature::from_xmss(&xmss_sign(&builder_xmss_sk, bid_root, 0).unwrap());
        assert!(verify_builder_signature_pq_das(&state, 0, Epoch::new(2), bid_root, &bls_bid_sig).unwrap());
        assert!(!verify_builder_signature_pq_das(&state, 0, Epoch::new(2), bid_root, &xmss_bid_sig).unwrap());

        // At epoch 3 (cutover active): XMSS accepted, BLS rejected!
        *state.slot_mut() = Epoch::new(3).start_slot(E::slots_per_epoch());
        assert!(!verify_voluntary_exit_signature_pq_das(&state, &bls_exit, &spec).unwrap());
        assert!(verify_voluntary_exit_signature_pq_das(&state, &xmss_exit, &spec).unwrap());

        let bid_domain_3 = spec.get_domain(
            Epoch::new(3),
            Domain::BeaconBuilder,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let bid_root_3 = ext_bid.signing_root(bid_domain_3);
        let bls_bid_sig_3 = ConsensusSignature::from_bls(&builder_kp.sk.sign(bid_root_3));
        let xmss_bid_sig_3 =
            ConsensusSignature::from_xmss(&xmss_sign(&builder_xmss_sk, bid_root_3, 1).unwrap());
        assert!(!verify_builder_signature_pq_das(&state, 0, Epoch::new(3), bid_root_3, &bls_bid_sig_3).unwrap());
        assert!(verify_builder_signature_pq_das(&state, 0, Epoch::new(3), bid_root_3, &xmss_bid_sig_3).unwrap());

        // Envelope verification at epoch 3 (external builder PQ).
        let mut env = ExecutionPayloadEnvelopePqDas::<E>::empty();
        env.payload.slot_number = state.slot();
        env.builder_index = 0;
        env.beacon_block_root = Hash256::repeat_byte(1);
        env.parent_beacon_block_root = Hash256::repeat_byte(2);
        let env_root = env.signing_root(bid_domain_3);
        let signed_env_xmss = SignedExecutionPayloadEnvelopePqDas {
            message: env.clone(),
            signature: ConsensusSignature::from_xmss(
                &xmss_sign(&builder_xmss_sk, env_root, 2).unwrap(),
            ),
        };
        let signed_env_bls = SignedExecutionPayloadEnvelopePqDas {
            message: env,
            signature: ConsensusSignature::from_bls(&builder_kp.sk.sign(env_root)),
        };
        assert!(
            verify_execution_payload_envelope_signature_pq_das(&state, &signed_env_xmss, &spec)
                .unwrap()
        );
        assert!(
            !verify_execution_payload_envelope_signature_pq_das(&state, &signed_env_bls, &spec)
                .unwrap()
        );
        let _ = SignedExecutionPayloadEnvelope::PqDas(signed_env_xmss);
    }

    #[test]
    fn secret_audit_anti_shirking_and_mixed_block_individual_vs_bulk() {
        let (mut state, keypairs, spec) = make_pq_das_state(64, 1);
        // Advance 1 slot so slot 8 is complete and state is at slot 9.
        per_slot_processing(
            &mut state,
            None,
            crate::GloasVerificationContext::FullVerification,
            &spec,
        )
        .unwrap();
        let audited_slot = state.slot() - 1;
        let proposer_idx = state.get_beacon_proposer_index(state.slot(), &spec).unwrap();

        // Register the proposer as PQ with real leanXMSS + leanVRF keys!
        let prop_xmss = XmssSecretKey::from_seed_pruned(&[11; 32], 0..=15).unwrap();
        let prop_vrf = lean_vrf::VrfKey::pruned([12; 32], 0..=63).unwrap();
        {
            let v = state.get_validator_mut(proposer_idx).unwrap();
            v.pq_pubkey = Bytes40::from(prop_xmss.public_key().to_bytes());
            v.vrf_root = VrfRoot::from(prop_vrf.root());
            v.pq_activation_epoch = Some(Epoch::new(0));
        }

        // Compute deterministic audit seed and audited committee for `audited_slot`.
        let randao_reveal = sign_randao_vrf(state.slot(), &prop_vrf);
        let mut ctxt_seed = ConsensusContext::new(state.slot());
        let seed_preimage = {
            let mut p = Vec::new();
            p.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
            p.extend_from_slice(randao_reveal.as_vrf().unwrap().first().unwrap().as_slice());
            Hash256::from_slice(&hash(&p))
        };
        let committee_count = state.get_committee_count_at_slot(audited_slot).unwrap();
        assert_eq!(committee_count, 2);
        let audited_idx =
            compute_audited_committee_index(seed_preimage, audited_slot, committee_count).unwrap();
        let committee = state
            .get_beacon_committee(audited_slot, audited_idx)
            .unwrap()
            .committee
            .to_vec();

        // Make the first committee member PQ-active and keep the rest BLS (mixed attestation!).
        let att_xmss = XmssSecretKey::from_seed_pruned(&[13; 32], 0..=15).unwrap();
        let pq_attester = committee[0];
        {
            let v = state.get_validator_mut(pq_attester).unwrap();
            v.pq_pubkey = Bytes40::from(att_xmss.public_key().to_bytes());
            v.pq_activation_epoch = Some(Epoch::new(0));
        }

        // Build attestation for all members of the audited committee.
        let att_data = AttestationData {
            slot: audited_slot,
            index: 0,
            beacon_block_root: *state.get_block_root(audited_slot).unwrap(),
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch: Epoch::new(1),
                root: match &state {
                    BeaconState::PqDas(pq) => pq.current_round_target_root,
                    _ => unreachable!(),
                },
            },
        };
        let att_domain = spec.get_domain(
            audited_slot.epoch(E::slots_per_epoch()),
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let att_root = att_data.signing_root(att_domain);
        let mut indexed: Vec<(usize, ConsensusSignature)> = committee
            .iter()
            .map(|&idx| {
                let sig = if idx == pq_attester {
                    ConsensusSignature::from_xmss(&xmss_sign(&att_xmss, att_root, 0).unwrap())
                } else {
                    ConsensusSignature::from_bls(&keypairs[idx].sk.sign(att_root))
                };
                (idx, sig)
            })
            .collect();
        indexed.sort_by_key(|(idx, _)| *idx);
        let sigs: Vec<ConsensusSignature> = indexed.into_iter().map(|(_, s)| s).collect();
        let mut agg_bits = ProgressiveBitList::with_capacity(committee.len());
        for i in 0..committee.len() {
            agg_bits.set(i, true).unwrap();
        }
        let mut committee_bits =
            BitVector::<<E as EthSpec>::MaxCommitteesPerSlotPqDas>::default();
        committee_bits.set(audited_idx as usize, true).unwrap();
        let att = AttestationPqDas {
            aggregation_bits: agg_bits,
            data: att_data.clone(),
            signature: ConsensusSignatures::<E>::new(sigs).unwrap(),
            committee_bits,
        };

        let bid = make_self_build_bid(&state);
        let body = BeaconBlockBodyPqDas {
            randao_reveal,
            eth1_data: state.eth1_data().unwrap().clone(),
            graffiti: Default::default(),
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: ProgressiveVariableList::new(vec![att.clone()]).unwrap(),
            deposits: Default::default(),
            voluntary_exits: Default::default(),
            bls_to_execution_changes: Default::default(),
            signed_execution_payload_bid: bid,
            parent_execution_requests: ExecutionRequestsPqDas::default(),
            _phantom: std::marker::PhantomData,
        };
        let block = BeaconBlock::PqDas(BeaconBlockPqDas {
            slot: state.slot(),
            proposer_index: proposer_idx as u64,
            parent_root: state.latest_block_header().tree_hash_root(),
            state_root: Hash256::ZERO,
            body,
        });
        let signed_block =
            sign_block_pq_das(&state, block.clone(), &keypairs[proposer_idx], Some(&prop_xmss), 0, &spec);

        // Verify seed helper matches our computed seed.
        assert_eq!(
            get_proposer_audit_seed(&state, block.body(), &mut ctxt_seed, &spec).unwrap(),
            seed_preimage
        );

        // Also verify BLS-proposer RANDAO + audit seed derivation.
        {
            let mut bls_state = state.clone();
            bls_state.get_validator_mut(proposer_idx).unwrap().pq_activation_epoch = None;
            let bls_reveal = sign_randao_bls(&bls_state, &keypairs[proposer_idx], &spec);
            let mut bls_body = match block.clone() {
                BeaconBlock::PqDas(b) => b.body,
                _ => unreachable!(),
            };
            bls_body.randao_reveal = bls_reveal.clone();
            let mut bls_ctxt = ConsensusContext::new(bls_state.slot());
            process_randao_pq_das(
                &mut bls_state,
                &bls_reveal,
                VerifySignatures::True,
                &mut bls_ctxt,
                &spec,
            )
            .unwrap();
            let mut expected_preimage = Vec::new();
            expected_preimage.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
            expected_preimage.extend_from_slice(bls_reveal.as_bytes());
            expected_preimage.extend_from_slice(&int_to_bytes8(bls_state.slot().as_u64()));
            let bls_block = BeaconBlock::PqDas(BeaconBlockPqDas {
                slot: bls_state.slot(),
                proposer_index: proposer_idx as u64,
                parent_root: Hash256::ZERO,
                state_root: Hash256::ZERO,
                body: bls_body,
            });
            assert_eq!(
                get_proposer_audit_seed(&bls_state, bls_block.body(), &mut bls_ctxt, &spec)
                    .unwrap(),
                Hash256::from_slice(&hash(&expected_preimage))
            );
        }

        // Both VerifyIndividual and VerifyBulk must accept the mixed BLS+XMSS block!
        let mut state_ind = state.clone();
        let mut ctxt_ind = ConsensusContext::new(state.slot());
        per_block_processing(
            &mut state_ind,
            &signed_block,
            BlockSignatureStrategy::VerifyIndividual,
            VerifyBlockRoot::True,
            &mut ctxt_ind,
            &spec,
        )
        .unwrap();

        let mut state_bulk = state.clone();
        let mut ctxt_bulk = ConsensusContext::new(state.slot());
        per_block_processing(
            &mut state_bulk,
            &signed_block,
            BlockSignatureStrategy::VerifyBulk,
            VerifyBlockRoot::True,
            &mut ctxt_bulk,
            &spec,
        )
        .unwrap();
        assert_eq!(
            state_ind.get_balance(proposer_idx).unwrap(),
            state_bulk.get_balance(proposer_idx).unwrap()
        );

        // Wrong committee index must be rejected.
        let mut bad_att = att.clone();
        let mut wrong_bits =
            BitVector::<<E as EthSpec>::MaxCommitteesPerSlotPqDas>::default();
        wrong_bits.set((1 - audited_idx) as usize, true).unwrap();
        bad_att.committee_bits = wrong_bits;
        let mut bad_block = block.clone();
        if let BeaconBlock::PqDas(b) = &mut bad_block {
            b.body.attestations = ProgressiveVariableList::new(vec![bad_att]).unwrap();
        }
        let bad_signed = sign_block_pq_das(
            &state,
            bad_block,
            &keypairs[proposer_idx],
            Some(&prop_xmss),
            1,
            &spec,
        );
        let mut bad_state = state.clone();
        let mut bad_ctxt = ConsensusContext::new(state.slot());
        let err = per_block_processing(
            &mut bad_state,
            &bad_signed,
            BlockSignatureStrategy::NoVerification,
            VerifyBlockRoot::True,
            &mut bad_ctxt,
            &spec,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            BlockProcessingError::AttestationInvalid {
                reason: AttestationInvalid::NotAuditedCommittee { .. },
                ..
            }
        ));

        // Missed-slot rollover (`slot - 2`) must be rejected.
        let mut missed_state = state.clone();
        per_slot_processing(
            &mut missed_state,
            None,
            crate::GloasVerificationContext::FullVerification,
            &spec,
        )
        .unwrap();
        let missed_range =
            get_block_audited_slot_range(&missed_state, missed_state.latest_block_header().slot, &spec)
                .unwrap();
        assert_eq!(missed_range, vec![missed_state.slot() - 1]);
        assert!(!missed_range.contains(&audited_slot));

        // Signature cap check.
        let mut cap_spec = spec.clone();
        cap_spec.max_attestation_signatures_per_block_pq_das = (committee.len() - 1) as u64;
        assert!(matches!(
            verify_signature_counts_pq_das(block.body(), &cap_spec),
            Err(BlockProcessingError::AttestationSignaturesLimitExceeded { .. })
        ));
        assert_eq!(XMSS_SIGNATURE_SIZE, 2264);
    }

    #[test]
    fn three_clause_attester_slashing_and_mixed_verification() {
        let (mut state, keypairs, spec) = make_pq_das_state(32, 1);
        let xmss_sk = XmssSecretKey::from_seed_pruned(&[21; 32], 0..=15).unwrap();
        {
            let v = state.get_validator_mut(0).unwrap();
            v.pq_pubkey = Bytes40::from(xmss_sk.public_key().to_bytes());
            v.pq_activation_epoch = Some(Epoch::new(0));
        }

        let make_indexed = |slot: u64,
                            source_epoch: u64,
                            target_epoch: u64,
                            target_root: u8,
                            leaf: u32|
         -> IndexedAttestationPqDas<E> {
            let data = AttestationData {
                slot: Slot::new(slot),
                index: 0,
                beacon_block_root: Hash256::repeat_byte(slot as u8),
                source: Checkpoint {
                    epoch: Epoch::new(source_epoch),
                    root: Hash256::repeat_byte(0x10),
                },
                target: Checkpoint {
                    epoch: Epoch::new(target_epoch),
                    root: Hash256::repeat_byte(target_root),
                },
            };
            let att_epoch = data.slot.epoch(E::slots_per_epoch());
            let domain = spec.get_domain(
                att_epoch,
                Domain::BeaconAttester,
                &state.fork(),
                state.genesis_validators_root(),
            );
            let root = data.signing_root(domain);
            let sig0 = ConsensusSignature::from_xmss(&xmss_sign(&xmss_sk, root, leaf).unwrap());
            let sig1 = ConsensusSignature::from_bls(&keypairs[1].sk.sign(root));
            IndexedAttestationPqDas {
                attesting_indices: ProgressiveVariableList::new(vec![0, 1]).unwrap(),
                data,
                signature: ConsensusSignatures::<E>::new(vec![sig0, sig1]).unwrap(),
            }
        };

        // 1. Legal multi-epoch re-vote (different epochs, same source & target) -> NOT slashable!
        let revote = AttesterSlashingPqDas {
            attestation_1: make_indexed(8, 0, 1, 0xaa, 0),
            attestation_2: make_indexed(16, 0, 1, 0xaa, 1),
        };
        assert_eq!(
            verify_attester_slashing(
                &state,
                AttesterSlashingRef::PqDas(&revote),
                VerifySignatures::True,
                &spec
            ),
            Err(BlockOperationError::invalid(
                AttesterSlashingInvalid::NotSlashable
            ))
        );

        // 2. Same-epoch equivocation -> slashable!
        let equivocation = AttesterSlashingPqDas {
            attestation_1: make_indexed(8, 0, 1, 0xaa, 2),
            attestation_2: make_indexed(9, 0, 1, 0xaa, 3),
        };
        assert_eq!(
            verify_attester_slashing_pq_das_serially(&state, &equivocation, &spec).unwrap(),
            vec![0, 1]
        );

        // 3. Cross-epoch FFG double vote (different target root) -> slashable!
        let double_vote = AttesterSlashingPqDas {
            attestation_1: make_indexed(8, 0, 1, 0xaa, 4),
            attestation_2: make_indexed(16, 0, 1, 0xbb, 5),
        };
        assert_eq!(
            verify_attester_slashing_pq_das_serially(&state, &double_vote, &spec).unwrap(),
            vec![0, 1]
        );

        // 4. Surround vote -> slashable!
        let surround = AttesterSlashingPqDas {
            attestation_1: make_indexed(8, 0, 4, 0xaa, 6),
            attestation_2: make_indexed(16, 1, 3, 0xbb, 7),
        };
        assert_eq!(
            verify_attester_slashing_pq_das_serially(&state, &surround, &spec).unwrap(),
            vec![0, 1]
        );
    }

    #[test]
    fn fork_boundary_parent_execution_payload_hashes_gloas_requests() {
        let (mut state, _, spec) = make_pq_das_state(32, 1);
        // Set parent bid slot to pre-fork Gloas epoch 0.
        let gloas_reqs = ExecutionRequestsGloas::<E>::default();
        let parent_hash = *state.latest_block_hash().unwrap();
        let bid = state.latest_execution_payload_bid_mut().unwrap();
        bid.slot = Slot::new(7);
        bid.block_hash = parent_hash;
        bid.execution_requests_root = gloas_reqs.tree_hash_root();

        let make_block = |reqs: ExecutionRequestsPqDas<E>| {
            let mut body = BeaconBlockBodyPqDas::<E> {
                randao_reveal: RandaoRevealPqDas::empty(),
                eth1_data: Eth1Data::default(),
                graffiti: Default::default(),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                bls_to_execution_changes: Default::default(),
                signed_execution_payload_bid: make_self_build_bid(&state),
                parent_execution_requests: reqs,
                _phantom: std::marker::PhantomData,
            };
            body.signed_execution_payload_bid.message.parent_block_hash = parent_hash;
            BeaconBlock::PqDas(BeaconBlockPqDas {
                slot: state.slot(),
                proposer_index: 0,
                parent_root: Hash256::ZERO,
                state_root: Hash256::ZERO,
                body,
            })
        };

        // Empty PQ registrations match Gloas root and succeed.
        let valid_block = make_block(ExecutionRequestsPqDas::default());
        process_parent_execution_payload_pq_das(&mut state.clone(), valid_block.to_ref(), &spec)
            .unwrap();

        // Non-empty validator PQ registration rejected at fork boundary.
        let mut bad_reqs = ExecutionRequestsPqDas::default();
        bad_reqs
            .validator_pq_registrations
            .push(ValidatorPqRegistrationRequestPqDas {
                source_address: Address::repeat_byte(1),
                validator_pubkey: bls::PublicKeyBytes::empty(),
                pq_data: FixedVector::from_elem(0),
            })
            .unwrap();
        let bad_block = make_block(bad_reqs);
        assert!(matches!(
            process_parent_execution_payload_pq_das(&mut state, bad_block.to_ref(), &spec),
            Err(BlockProcessingError::ExecutionRequestsRootMismatch { .. })
        ));

        // Sanity: keep unused test imports quiet.
        let _ = (
            initialize_epoch_cache::<E>,
            initialize_progressive_balances_cache::<E>,
            SignedBeaconBlockHeaderPqDas {
                message: BeaconBlockHeader::empty(),
                signature: ConsensusSignature::empty(),
            },
        );
    }
}
