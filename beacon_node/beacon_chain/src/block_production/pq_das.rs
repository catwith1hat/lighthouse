//! Block production at the `pq_das` fork (`specs/_features/pq_das/validator.md`).

use std::marker::PhantomData;
use std::sync::Arc;

use ethereum_hashing::hash;
use proto_array::PayloadStatus;
use ssz::{Encode, TryFromIter};
use ssz_types::ProgressiveVariableList;
use state_processing::envelope_processing::verify_execution_payload_envelope;
use state_processing::per_block_processing::pq_das::{
    apply_parent_execution_payload_pq_das, verify_exit_pq_das, verify_proposer_slashing_pq_das,
};
use state_processing::per_block_processing::{
    verify_attester_slashing_pq_das_serially, verify_bls_to_execution_change,
};
use state_processing::state_advance::complete_state_advance;
use state_processing::{
    BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, VerifySignatures,
};
use tracing::{debug, instrument, trace, warn};
use tree_hash::TreeHash;
use types::consts::gloas::BUILDER_INDEX_SELF_BUILD;
use types::consts::pq_das::DOMAIN_PQ_DAS_AUDIT;
use types::{
    AttestationPqDas, AttesterSlashingPqDas, BeaconBlock, BeaconBlockBodyPqDas,
    BeaconBlockPqDas, BeaconState, ConsensusSignature, Eth1Data, EthSpec,
    ExecutionPayloadEnvelope, ExecutionPayloadEnvelopePqDas, ExecutionRequestsPqDas, FullPayload,
    Graffiti, Hash256, ProposerSlashingPqDas, RandaoRevealPqDas, RelativeEpoch,
    SignedBeaconBlock, SignedBlsToExecutionChange, SignedExecutionPayloadBidPqDas,
    SignedExecutionPayloadEnvelope, SignedExecutionPayloadEnvelopePqDas,
    SignedExecutionPayloadEnvelopeSummary, SignedVoluntaryExitPqDas, Slot,
};

use super::gloas::{BID_VALUE_SELF_BUILD, BlockProductionResult, LocalBuildResult};
use super::pq_das_attestations::compute_block_attestations_pq_das;
use crate::pending_payload_envelopes::PendingEnvelopeData;
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, BlockProductionError,
    ProduceBlockVerification, graffiti_calculator::GraffitiSettings, metrics,
};

#[derive(Default)]
struct PqDasBlockOperations<E: EthSpec> {
    proposer_slashings: Vec<ProposerSlashingPqDas>,
    attester_slashings: Vec<AttesterSlashingPqDas<E>>,
    attestations: Vec<AttestationPqDas<E>>,
    voluntary_exits: Vec<SignedVoluntaryExitPqDas>,
    bls_to_execution_changes: Vec<SignedBlsToExecutionChange>,
}

struct PartialBeaconBlockPqDas<E: EthSpec> {
    slot: Slot,
    proposer_index: u64,
    parent_root: Hash256,
    randao_reveal: RandaoRevealPqDas,
    eth1_data: Eth1Data,
    graffiti: Graffiti,
    operations: PqDasBlockOperations<E>,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Produces a `pq_das` block at `produce_at_slot` on `state` with a locally built payload.
    #[instrument(level = "debug", skip_all)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn produce_block_on_state_pq_das(
        self: &Arc<Self>,
        state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        parent_payload_status: PayloadStatus,
        parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<T::EthSpec>>>,
        produce_at_slot: Slot,
        randao_reveal: RandaoRevealPqDas,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        debug!(slot = %produce_at_slot, "Producing pq_das block");
        let should_build_on_full = self
            .canonical_head
            .fork_choice_read_lock()
            .should_build_on_full(
                &parent_root,
                parent_payload_status,
                produce_at_slot,
                &self.spec,
            )
            .map_err(|e| {
                BlockProductionError::BeaconChain(Box::new(BeaconChainError::ForkChoiceError(e)))
            })?;

        let parent_execution_requests = if should_build_on_full {
            match parent_envelope.as_deref() {
                Some(SignedExecutionPayloadEnvelopeSummary::PqDas(summary)) => {
                    summary.execution_requests.clone()
                }
                Some(SignedExecutionPayloadEnvelopeSummary::Gloas(summary)) => {
                    ExecutionRequestsPqDas::from(summary.execution_requests.clone())
                }
                Some(SignedExecutionPayloadEnvelopeSummary::Izar(_)) => {
                    return Err(BlockProductionError::InvalidBlockVariant(
                        "pq_das block cannot build on an Izar parent payload".to_owned(),
                    ));
                }
                None if state.latest_block_header().slot == Slot::new(0) => {
                    ExecutionRequestsPqDas::default()
                }
                None => return Err(BlockProductionError::MissingParentExecutionPayload),
            }
        } else {
            ExecutionRequestsPqDas::default()
        };

        let chain = self.clone();
        let graffiti = self
            .graffiti_calculator
            .get_graffiti(graffiti_settings)
            .await;
        let parent_execution_requests_for_ops = parent_execution_requests.clone();
        let (partial_beacon_block, state) = self
            .task_executor
            .spawn_blocking_handle(
                move || {
                    chain.produce_partial_beacon_block_pq_das(
                        state,
                        state_root_opt,
                        parent_root,
                        produce_at_slot,
                        randao_reveal,
                        graffiti,
                        should_build_on_full,
                        &parent_execution_requests_for_ops,
                    )
                },
                "produce_partial_beacon_block_pq_das",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;

        let parent_bid = state.latest_execution_payload_bid()?;
        let executed_ancestor_hash = if should_build_on_full {
            parent_bid.block_hash
        } else {
            parent_bid.parent_block_hash
        };
        let (local_signed_bid, local_build) = self
            .clone()
            .produce_execution_payload_bid(
                &state,
                parent_envelope,
                produce_at_slot,
                BID_VALUE_SELF_BUILD,
                BUILDER_INDEX_SELF_BUILD,
                executed_ancestor_hash,
                None,
            )
            .await?;

        let chain = self.clone();
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    chain.complete_partial_beacon_block_pq_das(
                        partial_beacon_block,
                        local_signed_bid.message,
                        local_build,
                        parent_execution_requests,
                        state,
                        verification,
                    )
                },
                "complete_partial_beacon_block_pq_das",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)?
    }

    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all, level = "debug")]
    fn produce_partial_beacon_block_pq_das(
        self: &Arc<Self>,
        mut state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        produce_at_slot: Slot,
        randao_reveal: RandaoRevealPqDas,
        graffiti: Graffiti,
        should_build_on_full: bool,
        parent_execution_requests: &ExecutionRequestsPqDas<T::EthSpec>,
    ) -> Result<(PartialBeaconBlockPqDas<T::EthSpec>, BeaconState<T::EthSpec>), BlockProductionError>
    {
        if state.slot() > produce_at_slot {
            return Err(BlockProductionError::StateSlotTooHigh {
                produce_at_slot,
                state_slot: state.slot(),
            });
        }

        let slot_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_SLOT_PROCESS_TIMES);
        complete_state_advance(
            &mut state,
            state_root_opt,
            produce_at_slot,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
        )?;
        drop(slot_timer);

        state.build_committee_cache(RelativeEpoch::Previous, &self.spec)?;
        state.build_committee_cache(RelativeEpoch::Current, &self.spec)?;
        state.apply_pending_mutations()?;

        let parent_slot = state.latest_block_header().slot;
        let mut ops_state = state.clone();
        if should_build_on_full {
            apply_parent_execution_payload_pq_das(
                &mut ops_state,
                parent_execution_requests,
                &self.spec,
            )?;
        }

        let proposer_index = ops_state.get_beacon_proposer_index(ops_state.slot(), &self.spec)? as u64;
        let audit_seed = compute_audit_seed_for_production(
            &ops_state,
            proposer_index as usize,
            &randao_reveal,
        )?;
        let eth1_data = ops_state.eth1_data()?.clone();
        let operations = self.get_pq_das_block_operations(&ops_state, parent_slot, audit_seed)?;

        Ok((
            PartialBeaconBlockPqDas {
                slot: state.slot(),
                proposer_index,
                parent_root,
                randao_reveal,
                eth1_data,
                graffiti,
                operations,
            },
            state,
        ))
    }

    fn get_pq_das_block_operations(
        &self,
        state: &BeaconState<T::EthSpec>,
        parent_slot: Slot,
        audit_seed: Hash256,
    ) -> Result<PqDasBlockOperations<T::EthSpec>, BlockProductionError> {
        let max_signatures = self.spec.max_attestation_signatures_per_block as usize;

        let (mut proposer_slashings, mut attester_slashings, mut voluntary_exits) =
            self.op_pool.get_slashings_and_exits_pq_das(state, &self.spec);
        let mut bls_to_execution_changes =
            self.op_pool.get_bls_to_execution_changes(state, &self.spec);

        proposer_slashings.retain(|slashing| {
            verify_proposer_slashing_pq_das(slashing, state, VerifySignatures::True, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        proposer_index = slashing.proposer_index(),
                        "Attempted to include an invalid pq_das proposer slashing"
                    );
                })
                .is_ok()
        });
        attester_slashings.retain(|slashing| {
            verify_attester_slashing_pq_das_serially(state, slashing, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        "Attempted to include an invalid pq_das attester slashing"
                    );
                })
                .is_ok()
        });
        voluntary_exits.retain(|exit| {
            verify_exit_pq_das(state, None, exit, VerifySignatures::True, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        validator_index = exit.message.validator_index,
                        "Attempted to include an invalid pq_das voluntary exit"
                    );
                })
                .is_ok()
        });
        bls_to_execution_changes.retain(|change| {
            verify_bls_to_execution_change(state, change, VerifySignatures::True, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        validator_index = change.message.validator_index,
                        "Attempted to include an invalid BLS to execution change"
                    );
                })
                .is_ok()
        });

        let attester_slashing_signatures = attester_slashings
            .iter()
            .map(|slashing| {
                slashing
                    .attestation_1
                    .attesting_indices
                    .len()
                    .saturating_add(slashing.attestation_2.attesting_indices.len())
            })
            .fold(0usize, usize::saturating_add);

        let attestation_packing_timer =
            metrics::start_timer(&metrics::BLOCK_PRODUCTION_ATTESTATION_TIMES);
        let ordinary_limit = max_signatures.saturating_sub(attester_slashing_signatures);
        let pool = self.single_attestation_pool_pq_das.read();
        let attestations = compute_block_attestations_pq_das(
            state,
            parent_slot,
            audit_seed,
            &pool,
            ordinary_limit,
            &self.spec,
        )?;
        drop(pool);
        drop(attestation_packing_timer);

        Ok(PqDasBlockOperations {
            proposer_slashings,
            attester_slashings,
            attestations,
            voluntary_exits,
            bls_to_execution_changes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all, level = "debug")]
    fn complete_partial_beacon_block_pq_das(
        &self,
        partial_beacon_block: PartialBeaconBlockPqDas<T::EthSpec>,
        bid: types::ExecutionPayloadBid<T::EthSpec>,
        local_build: LocalBuildResult<T::EthSpec>,
        parent_execution_requests: ExecutionRequestsPqDas<T::EthSpec>,
        mut state: BeaconState<T::EthSpec>,
        verification: ProduceBlockVerification,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        let LocalBuildResult {
            payload_data,
            payload_value,
            ..
        } = local_build;

        let types::ExecutionRequests::PqDas(execution_requests) = payload_data.execution_requests
        else {
            return Err(BlockProductionError::InvalidBlockVariant(
                "expected PqDas requests from getPayloadV6".to_owned(),
            ));
        };

        let PartialBeaconBlockPqDas {
            slot,
            proposer_index,
            parent_root,
            randao_reveal,
            eth1_data,
            graffiti,
            operations,
        } = partial_beacon_block;

        let beacon_block = BeaconBlock::PqDas(BeaconBlockPqDas {
            slot,
            proposer_index,
            parent_root,
            state_root: Hash256::ZERO,
            body: BeaconBlockBodyPqDas {
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings: ProgressiveVariableList::try_from_iter(
                    operations.proposer_slashings,
                )
                .map_err(BlockProductionError::SszTypesError)?,
                attester_slashings: ProgressiveVariableList::try_from_iter(
                    operations.attester_slashings,
                )
                .map_err(BlockProductionError::SszTypesError)?,
                attestations: ProgressiveVariableList::try_from_iter(operations.attestations)
                    .map_err(BlockProductionError::SszTypesError)?,
                deposits: ProgressiveVariableList::empty(),
                voluntary_exits: ProgressiveVariableList::try_from_iter(operations.voluntary_exits)
                    .map_err(BlockProductionError::SszTypesError)?,
                bls_to_execution_changes: ProgressiveVariableList::try_from_iter(
                    operations.bls_to_execution_changes,
                )
                .map_err(BlockProductionError::SszTypesError)?,
                signed_execution_payload_bid: SignedExecutionPayloadBidPqDas {
                    message: bid,
                    signature: ConsensusSignature::empty(),
                },
                parent_execution_requests,
                _phantom: PhantomData::<FullPayload<T::EthSpec>>,
            },
        });

        let signed_beacon_block =
            SignedBeaconBlock::from_block_pq_das(beacon_block, ConsensusSignature::empty())?;

        let block_size = signed_beacon_block.ssz_bytes_len();
        debug!(%block_size, "Produced pq_das block on state");
        metrics::observe(&metrics::BLOCK_SIZE, block_size as f64);

        if block_size > self.config.max_network_size {
            return Err(BlockProductionError::BlockTooLarge(block_size));
        }

        let process_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_PROCESS_TIMES);
        let signature_strategy = match verification {
            ProduceBlockVerification::VerifyRandao => BlockSignatureStrategy::VerifyRandao,
            ProduceBlockVerification::NoVerification => BlockSignatureStrategy::NoVerification,
        };
        let mut ctxt = ConsensusContext::new(signed_beacon_block.slot());
        let consensus_block_value = self
            .compute_beacon_block_reward(signed_beacon_block.message(), &mut state)
            .map(|reward| reward.total)
            .unwrap_or(0);

        state_processing::per_block_processing(
            &mut state,
            &signed_beacon_block,
            signature_strategy,
            VerifyBlockRoot::True,
            &mut ctxt,
            &self.spec,
        )?;
        drop(process_timer);

        let state_root_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_STATE_ROOT_TIMES);
        let state_root = state.update_tree_hash_cache()?;
        drop(state_root_timer);

        let mut block = signed_beacon_block.into_message();
        *block.state_root_mut() = state_root;

        let beacon_block_root = block.tree_hash_root();
        let signed_envelope =
            SignedExecutionPayloadEnvelope::PqDas(SignedExecutionPayloadEnvelopePqDas {
                message: ExecutionPayloadEnvelopePqDas {
                    payload: payload_data.payload,
                    execution_requests,
                    builder_index: payload_data.builder_index,
                    beacon_block_root,
                    parent_beacon_block_root: block.parent_root(),
                },
                signature: ConsensusSignature::empty(),
            });

        verify_execution_payload_envelope(
            &state,
            &signed_envelope,
            VerifySignatures::False,
            state_root,
            &self.spec,
        )
        .map_err(BlockProductionError::EnvelopeProcessingError)?;

        let (blobs, kzg_proofs) = payload_data.blobs_and_proofs;
        let envelope: Arc<ExecutionPayloadEnvelope<T::EthSpec>> =
            Arc::new(signed_envelope.into_message());
        let blobs = Arc::new(blobs);
        self.pending_payload_envelopes
            .write()
            .insert(PendingEnvelopeData {
                envelope: envelope.clone(),
                blobs_and_proofs: Some((blobs.clone(), kzg_proofs.clone())),
            });

        debug!(
            %beacon_block_root,
            slot = %payload_data.slot,
            "Cached pending pq_das execution payload envelope"
        );
        metrics::inc_counter(&metrics::BLOCK_PRODUCTION_SUCCESSES);
        trace!(
            parent = ?block.parent_root(),
            attestations = block.body().attestations_len(),
            slot = %block.slot(),
            "Produced pq_das beacon block"
        );

        Ok((
            block,
            state,
            consensus_block_value,
            payload_value,
            Some((envelope, kzg_proofs, blobs)),
            None,
        ))
    }
}

/// Computes the deterministic audit seed from `randao_reveal`, matching
/// `state_processing::per_block_processing::pq_das::get_proposer_audit_seed`.
fn compute_audit_seed_for_production<E: EthSpec>(
    state: &BeaconState<E>,
    proposer_index: usize,
    reveal: &RandaoRevealPqDas,
) -> Result<Hash256, BlockProductionError> {
    let proposer = state.get_validator(proposer_index)?;
    let epoch = state.current_epoch();
    if proposer.is_pq_validator(epoch) {
        let proof = reveal
            .as_vrf()
            .ok_or(BlockProductionError::IncorrectRandaoReveal(
                types::ForkName::PqDas,
            ))?;
        let secret = proof
            .first()
            .ok_or(BlockProductionError::IncorrectRandaoReveal(
                types::ForkName::PqDas,
            ))?;
        let mut preimage = Vec::with_capacity(DOMAIN_PQ_DAS_AUDIT.len() + secret.0.len());
        preimage.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
        preimage.extend_from_slice(secret.as_slice());
        Ok(Hash256::from_slice(&hash(&preimage)))
    } else {
        let mut preimage = Vec::with_capacity(DOMAIN_PQ_DAS_AUDIT.len() + reveal.len() + 8);
        preimage.extend_from_slice(&DOMAIN_PQ_DAS_AUDIT);
        preimage.extend_from_slice(reveal.as_bytes());
        preimage.extend_from_slice(&state.slot().as_u64().to_le_bytes());
        Ok(Hash256::from_slice(&hash(&preimage)))
    }
}

#[cfg(test)]
mod tests;
