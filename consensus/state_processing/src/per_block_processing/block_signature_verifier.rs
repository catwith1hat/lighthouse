#![allow(clippy::arithmetic_side_effects)]

use super::izar::is_valid_randao_reveal_izar;
use super::pq_das::{
    bls_check_for_builder, bls_check_for_validator, indexed_attestation_signing_root_pq_das,
    verify_signature_counts_pq_das,
};
use super::signature_sets::{Error as SignatureSetError, *};
use super::xmss_signature_sets::{
    XmssSignatureSet, block_proposal_xmss_signature_set, execution_payload_bid_xmss_signature_set,
    indexed_attestation_xmss_signature_sets, proposer_slashing_xmss_signature_sets,
    verify_xmss_signature_sets,
};
use crate::per_block_processing::errors::{
    AttestationInvalid, BlockOperationError, PayloadAttestationInvalid,
};
use crate::{ConsensusContext, ContextError};
use bls::{PublicKey, PublicKeyBytes, SignatureSet, verify_signature_sets};
use rayon::prelude::*;
use std::borrow::Cow;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime};
use tree_hash::TreeHash;
use types::{
    AbstractExecPayload, AttestationRef, AttesterSlashingRef, BeaconState, BeaconStateError,
    ChainSpec, Domain, EthSpec, Hash256, IndexedAttestationIzar, IndexedAttestationPqDas,
    IndexedAttestationRef, SignedBeaconBlock, SignedRoot, SigningData, is_valid_vrf_proof,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// All public keys were found but signature verification failed. The block is invalid.
    SignatureInvalid,
    /// An attestation in the block was invalid. The block is invalid.
    AttestationValidationError(BlockOperationError<AttestationInvalid>),
    /// A payload attestation in the block was invalid. The block is invalid.
    PayloadAttestationValidationError(BlockOperationError<PayloadAttestationInvalid>),
    /// There was an error attempting to read from a `BeaconState`. Block
    /// validity was not determined.
    BeaconStateError(BeaconStateError),
    /// The `BeaconBlock` has a `proposer_index` that does not match the index we computed locally.
    ///
    /// The block is invalid.
    IncorrectBlockProposer { block: u64, local_shuffling: u64 },
    /// Failed to load a signature set. The block may be invalid or we failed to process it.
    SignatureSetError(SignatureSetError),
    /// Error related to the consensus context, likely the proposer index or block root calc.
    ContextError(ContextError),
}

impl From<BeaconStateError> for Error {
    fn from(e: BeaconStateError) -> Error {
        Error::BeaconStateError(e)
    }
}

impl From<ContextError> for Error {
    fn from(e: ContextError) -> Error {
        Error::ContextError(e)
    }
}

impl From<SignatureSetError> for Error {
    fn from(e: SignatureSetError) -> Error {
        match e {
            // Make a special distinction for `IncorrectBlockProposer` since it indicates an
            // invalid block, not an internal error.
            SignatureSetError::IncorrectBlockProposer {
                block,
                local_shuffling,
            } => Error::IncorrectBlockProposer {
                block,
                local_shuffling,
            },
            e => Error::SignatureSetError(e),
        }
    }
}

impl From<BlockOperationError<AttestationInvalid>> for Error {
    fn from(e: BlockOperationError<AttestationInvalid>) -> Error {
        Error::AttestationValidationError(e)
    }
}

impl From<BlockOperationError<PayloadAttestationInvalid>> for Error {
    fn from(e: BlockOperationError<PayloadAttestationInvalid>) -> Error {
        Error::PayloadAttestationValidationError(e)
    }
}

/// Reads the BLS signatures and keys from a `SignedBeaconBlock`, storing them as a `Vec<SignatureSet>`.
///
/// This allows for optimizations related to batch BLS operations (see the
/// `Self::verify_entire_block(..)` function).
///
/// The signatures of an Izar block are XMSS signatures, which are stored as `XmssSignatureSet`s
/// and verified in parallel. Their public keys are read from the validator and builder records
/// of the state, not through `get_pubkey`. The RANDAO reveal of an Izar block is a VRF proof, which
/// is checked when it is included.
pub struct BlockSignatureVerifier<'a, E, F, D>
where
    E: EthSpec,
    F: Fn(usize) -> Option<Cow<'a, PublicKey>> + Clone,
    D: Fn(&'a PublicKeyBytes) -> Option<Cow<'a, PublicKey>>,
{
    get_pubkey: F,
    decompressor: D,
    state: &'a BeaconState<E>,
    spec: &'a ChainSpec,
    sets: ParallelSignatureSets<'a>,
}

/// Native evidence for one block within the existing short-circuiting XMSS batch.
#[derive(Default)]
pub struct OrdinaryXmssStats {
    pub input: Option<usize>,
    pub started: Option<(SystemTime, Instant)>,
    pub finished: Option<(SystemTime, Instant)>,
    pub comparable: bool,
    range: Range<usize>,
    fresh: AtomicUsize,
    failed: AtomicBool,
}

impl OrdinaryXmssStats {
    pub fn fresh(&self) -> usize {
        self.fresh.load(Ordering::Relaxed)
    }

    pub fn invalid(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct ParallelSignatureSets<'a> {
    sets: Vec<SignatureSet<'a>>,
    /// Owned BLS signature checks decoded from `pq_das` `ConsensusSignature` fields.
    pq_das_bls_sets: Vec<(PublicKey, Hash256, bls::Signature)>,
    /// The XMSS signatures of an Izar or PQ-DAS block.
    xmss_sets: Vec<XmssSignatureSet<'a>>,
    /// Set for an Izar block, which has no BLS signature: `sets` is then empty, which is valid.
    izar: bool,
    /// Set for a PQ-DAS block, which may have zero borrowed BLS `sets`.
    pq_das: bool,
    /// Set if an Izar or PQ-DAS block was found invalid while its signatures were included: its
    /// RANDAO reveal is not valid, or one of its attestations does not carry one signature for
    /// each attester. Verification then fails, as for an invalid signature.
    invalid: bool,
}

impl<'a> From<Vec<SignatureSet<'a>>> for ParallelSignatureSets<'a> {
    fn from(sets: Vec<SignatureSet<'a>>) -> Self {
        Self {
            sets,
            pq_das_bls_sets: Vec::new(),
            xmss_sets: Vec::new(),
            izar: false,
            pq_das: false,
            invalid: false,
        }
    }
}

impl<'a, E, F, D> BlockSignatureVerifier<'a, E, F, D>
where
    E: EthSpec,
    F: Fn(usize) -> Option<Cow<'a, PublicKey>> + Clone,
    D: Fn(&'a PublicKeyBytes) -> Option<Cow<'a, PublicKey>>,
{
    /// Create a new verifier without any included signatures. See the `include...` functions to
    /// add signatures, and the `verify`
    pub fn new(
        state: &'a BeaconState<E>,
        get_pubkey: F,
        decompressor: D,
        spec: &'a ChainSpec,
    ) -> Self {
        Self {
            get_pubkey,
            decompressor,
            state,
            spec,
            sets: ParallelSignatureSets::default(),
        }
    }

    /// Verify all* the signatures in the given `SignedBeaconBlock`, returning `Ok(())` if the signatures
    /// are valid.
    ///
    /// * : _Does not verify any signatures in `block.body.deposits`. A block is still valid if it
    ///   contains invalid signatures on deposits._
    ///
    /// See `Self::verify` for more detail.
    pub fn verify_entire_block<Payload: AbstractExecPayload<E>>(
        state: &'a BeaconState<E>,
        get_pubkey: F,
        decompressor: D,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        spec: &'a ChainSpec,
    ) -> Result<()> {
        let mut verifier = Self::new(state, get_pubkey, decompressor, spec);
        verifier.include_all_signatures(block, ctxt)?;
        verifier.verify()
    }

    /// Includes all signatures on the block (except the deposit signatures) for verification.
    pub fn include_all_signatures<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_all_signatures_observed(block, ctxt, None)
    }

    pub fn include_all_signatures_observed<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        ordinary: Option<&mut OrdinaryXmssStats>,
    ) -> Result<()> {
        let block_root = Some(ctxt.get_current_block_root(block)?);
        let verified_proposer_index =
            Some(ctxt.get_proposer_index_from_epoch_state(self.state, self.spec)?);

        self.include_block_proposal(block, block_root, verified_proposer_index)?;
        self.include_all_signatures_except_proposal_observed(block, ctxt, ordinary)?;

        Ok(())
    }

    /// Includes all signatures on the block (except the deposit signatures and the proposal
    /// signature) for verification.
    ///
    /// For an Izar block these are the XMSS signatures of its proposer slashings, attester
    /// slashings, attestations and bid, and its RANDAO reveal is checked right away.
    pub fn include_all_signatures_except_proposal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_all_signatures_except_proposal_observed(block, ctxt, None)
    }

    pub fn include_all_signatures_except_proposal_observed<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        ordinary: Option<&mut OrdinaryXmssStats>,
    ) -> Result<()> {
        let verified_proposer_index =
            Some(ctxt.get_proposer_index_from_epoch_state(self.state, self.spec)?);

        if block.fork_name_unchecked().izar_enabled() {
            self.sets.izar = true;
            // Bound the work before allocating signature sets or running any XMSS verification.
            if super::izar::verify_signature_counts(block.message().body(), self.spec).is_err() {
                self.sets.invalid = true;
                return Ok(());
            }
            self.include_randao_reveal(block, verified_proposer_index)?;
            self.include_proposer_slashings(block)?;
            self.include_attester_slashings(block)?;
            if let Some(ordinary) = ordinary {
                let start = self.sets.xmss_sets.len();
                ordinary.started = Some((SystemTime::now(), Instant::now()));
                let mut input = 0usize;
                self.include_attestations_inner(block, ctxt, Some(&mut input))?;
                ordinary.input = Some(input);
                ordinary.range = start..self.sets.xmss_sets.len();
            } else {
                self.include_attestations(block, ctxt)?;
            }
            self.include_execution_payload_bid(block)?;
            return Ok(());
        }

        if block.fork_name_unchecked().pq_das_enabled() {
            self.sets.pq_das = true;
            if verify_signature_counts_pq_das(block.message().body(), self.spec).is_err() {
                self.sets.invalid = true;
                return Ok(());
            }
            self.include_randao_reveal(block, verified_proposer_index)?;
            self.include_proposer_slashings(block)?;
            self.include_attester_slashings(block)?;
            self.include_attestations(block, ctxt)?;
            self.include_exits(block)?;
            self.include_bls_to_execution_changes(block)?;
            self.include_execution_payload_bid(block)?;
            return Ok(());
        }

        self.include_randao_reveal(block, verified_proposer_index)?;
        self.include_proposer_slashings(block)?;
        self.include_attester_slashings(block)?;
        self.include_attestations(block, ctxt)?;
        // Deposits are not included because they can legally have invalid signatures.
        self.include_exits(block)?;
        self.include_sync_aggregate(block)?;
        self.include_bls_to_execution_changes(block)?;
        self.include_execution_payload_bid(block)?;
        self.include_payload_attestations(block, ctxt)?;

        Ok(())
    }

    /// Includes the block signature for `self.block` for verification.
    pub fn include_block_proposal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        block_root: Option<Hash256>,
        verified_proposer_index: Option<u64>,
    ) -> Result<()> {
        if block.fork_name_unchecked().izar_enabled() {
            self.sets.izar = true;
            let set = block_proposal_xmss_signature_set(
                self.state,
                block,
                block_root,
                verified_proposer_index,
                self.spec,
            )?;
            self.sets.xmss_sets.push(set);
            return Ok(());
        }

        if block.fork_name_unchecked().pq_das_enabled() {
            self.sets.pq_das = true;
            block
                .fork_name(self.spec)
                .map_err(SignatureSetError::InconsistentBlockFork)?;
            let proposer_index = if let Some(proposer_index) = verified_proposer_index {
                proposer_index
            } else {
                self.state
                    .get_beacon_proposer_index(block.slot(), self.spec)? as u64
            };
            if proposer_index != block.message().proposer_index() {
                return Err(SignatureSetError::IncorrectBlockProposer {
                    block: block.message().proposer_index(),
                    local_shuffling: proposer_index,
                }
                .into());
            }
            let proposer_epoch = block.slot().epoch(E::slots_per_epoch());
            let domain = self.spec.get_domain(
                proposer_epoch,
                Domain::BeaconProposer,
                &self.state.fork(),
                self.state.genesis_validators_root(),
            );
            let message = if let Some(root) = block_root {
                SigningData {
                    object_root: root,
                    domain,
                }
                .tree_hash_root()
            } else {
                block.message().signing_root(domain)
            };
            let sig = block.signature_pq_das()?;
            let validator = self.state.get_validator(proposer_index as usize)?;
            if validator.is_pq_validator(proposer_epoch) {
                if let Some(xmss_sig) = sig.as_xmss() {
                    self.sets.xmss_sets.push(XmssSignatureSet::owned(
                        validator.pq_pubkey_xmss(),
                        message,
                        xmss_sig,
                    ));
                } else {
                    self.sets.invalid = true;
                }
            } else if let Some(check) =
                bls_check_for_validator(self.state, proposer_index as usize, message, sig)?
            {
                self.sets.pq_das_bls_sets.push(check);
            } else {
                self.sets.invalid = true;
            }
            return Ok(());
        }

        let set = block_proposal_signature_set(
            self.state,
            self.get_pubkey.clone(),
            block,
            block_root,
            verified_proposer_index,
            self.spec,
        )?;
        self.sets.push(set);
        Ok(())
    }

    /// Includes the randao signature for `self.block` for verification.
    ///
    /// The RANDAO reveal of an Izar block is a VRF proof, not a signature. It is checked here, and
    /// `Self::verify` fails if it is not valid.
    pub fn include_randao_reveal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        verified_proposer_index: Option<u64>,
    ) -> Result<()> {
        if let Ok(randao_reveal) = block.message().body().randao_reveal_izar() {
            let proposer_index = if let Some(proposer_index) = verified_proposer_index {
                proposer_index
            } else {
                self.state
                    .get_beacon_proposer_index(block.slot(), self.spec)? as u64
            };
            // The state need not have been advanced to the slot of the block.
            if !is_valid_randao_reveal_izar(
                self.state,
                proposer_index,
                block.slot(),
                randao_reveal,
            )? {
                self.sets.invalid = true;
            }
            return Ok(());
        }

        if let Ok(randao_reveal) = block.message().body().randao_reveal_pq_das() {
            self.sets.pq_das = true;
            let proposer_index = if let Some(proposer_index) = verified_proposer_index {
                proposer_index
            } else {
                self.state
                    .get_beacon_proposer_index(block.slot(), self.spec)? as u64
            };
            let epoch = block.slot().epoch(E::slots_per_epoch());
            let proposer = self.state.get_validator(proposer_index as usize)?;
            if proposer.is_pq_validator(epoch) {
                match randao_reveal.as_vrf() {
                    Some(proof) if is_valid_vrf_proof(&proof, block.slot(), proposer.vrf_root) => {}
                    _ => self.sets.invalid = true,
                }
            } else {
                let domain = self.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &self.state.fork(),
                    self.state.genesis_validators_root(),
                );
                let signing_root = epoch.signing_root(domain);
                match (randao_reveal.as_bls(), proposer.pubkey.decompress()) {
                    (Some(sig), Ok(pk)) => self.sets.pq_das_bls_sets.push((pk, signing_root, sig)),
                    _ => self.sets.invalid = true,
                }
            }
            return Ok(());
        }

        let set = randao_signature_set(
            self.state,
            self.get_pubkey.clone(),
            block.message(),
            verified_proposer_index,
            self.spec,
        )?;
        self.sets.push(set);
        Ok(())
    }

    /// Includes all signatures in `self.block.body.proposer_slashings` for verification.
    pub fn include_proposer_slashings<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(proposer_slashings) = block.message().body().proposer_slashings_izar() {
            for proposer_slashing in proposer_slashings.iter() {
                let (set_1, set_2) = proposer_slashing_xmss_signature_sets(
                    self.state,
                    proposer_slashing,
                    self.spec,
                )?;
                self.sets.xmss_sets.push(set_1);
                self.sets.xmss_sets.push(set_2);
            }
            return Ok(());
        }

        if let Ok(proposer_slashings) = block.message().body().proposer_slashings_pq_das() {
            self.sets.pq_das = true;
            for proposer_slashing in proposer_slashings.iter() {
                let proposer_index = proposer_slashing.proposer_index() as usize;
                for signed_header in [
                    &proposer_slashing.signed_header_1,
                    &proposer_slashing.signed_header_2,
                ] {
                    let epoch = signed_header.message.slot.epoch(E::slots_per_epoch());
                    let domain = self.spec.get_domain(
                        epoch,
                        Domain::BeaconProposer,
                        &self.state.fork(),
                        self.state.genesis_validators_root(),
                    );
                    let message = signed_header.message.signing_root(domain);
                    let validator = self.state.get_validator(proposer_index)?;
                    if validator.is_pq_validator(epoch) {
                        if let Some(xmss_sig) = signed_header.signature.as_xmss() {
                            self.sets.xmss_sets.push(XmssSignatureSet::owned(
                                validator.pq_pubkey_xmss(),
                                message,
                                xmss_sig,
                            ));
                        } else {
                            self.sets.invalid = true;
                        }
                    } else if let Some(check) = bls_check_for_validator(
                        self.state,
                        proposer_index,
                        message,
                        &signed_header.signature,
                    )? {
                        self.sets.pq_das_bls_sets.push(check);
                    } else {
                        self.sets.invalid = true;
                    }
                }
            }
            return Ok(());
        }

        let proposer_slashings = block.message().body().proposer_slashings()?;

        self.sets.sets.reserve(proposer_slashings.len() * 2);

        proposer_slashings.iter().try_for_each(|proposer_slashing| {
            let (set_1, set_2) = proposer_slashing_signature_set(
                self.state,
                self.get_pubkey.clone(),
                proposer_slashing,
                self.spec,
            )?;

            self.sets.push(set_1);
            self.sets.push(set_2);

            Ok(())
        })
    }

    /// Includes all signatures in `self.block.body.attester_slashings` for verification.
    pub fn include_attester_slashings<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        self.sets
            .sets
            .reserve(block.message().body().attester_slashings_len() * 2);

        block
            .message()
            .body()
            .attester_slashings()
            .try_for_each(|attester_slashing| {
                if let AttesterSlashingRef::Izar(attester_slashing) = attester_slashing {
                    for indexed_attestation in [
                        &attester_slashing.attestation_1,
                        &attester_slashing.attestation_2,
                    ] {
                        self.include_indexed_attestation_izar(indexed_attestation)?;
                    }
                    return Ok(());
                }

                if let AttesterSlashingRef::PqDas(attester_slashing) = attester_slashing {
                    for indexed_attestation in [
                        &attester_slashing.attestation_1,
                        &attester_slashing.attestation_2,
                    ] {
                        self.include_indexed_attestation_pq_das(indexed_attestation)?;
                    }
                    return Ok(());
                }

                let (set_1, set_2) = attester_slashing_signature_sets(
                    self.state,
                    self.get_pubkey.clone(),
                    attester_slashing,
                    self.spec,
                )?;

                self.sets.push(set_1);
                self.sets.push(set_2);

                Ok(())
            })
    }

    /// Includes the XMSS signature of each attester of the Izar `indexed_attestation`.
    ///
    /// An attestation that does not carry one signature for each attester is invalid, and
    /// `Self::verify` fails.
    fn include_indexed_attestation_izar(
        &mut self,
        indexed_attestation: &IndexedAttestationIzar<E>,
    ) -> Result<()> {
        match indexed_attestation_xmss_signature_sets(self.state, indexed_attestation, self.spec) {
            Ok(signature_sets) => self.sets.xmss_sets.extend(signature_sets),
            Err(SignatureSetError::XmssSignatureCountMismatch { .. }) => {
                self.sets.invalid = true;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Includes the dual-mode signatures of a `pq_das` indexed attestation.
    fn include_indexed_attestation_pq_das(
        &mut self,
        indexed_attestation: &IndexedAttestationPqDas<E>,
    ) -> Result<()> {
        self.sets.pq_das = true;
        if indexed_attestation.signature.len() != indexed_attestation.attesting_indices.len() {
            self.sets.invalid = true;
            return Ok(());
        }
        let att_epoch = indexed_attestation.data.slot.epoch(E::slots_per_epoch());
        let signing_root =
            indexed_attestation_signing_root_pq_das(self.state, indexed_attestation, self.spec);
        for (&validator_index, signature) in indexed_attestation
            .attesting_indices
            .iter()
            .zip(indexed_attestation.signature.iter())
        {
            let validator = self.state.get_validator(validator_index as usize)?;
            if validator.is_pq_validator(att_epoch) {
                if let Some(xmss_sig) = signature.as_xmss() {
                    self.sets.xmss_sets.push(XmssSignatureSet::owned(
                        validator.pq_pubkey_xmss(),
                        signing_root,
                        xmss_sig,
                    ));
                } else {
                    self.sets.invalid = true;
                }
            } else if let Some(check) =
                bls_check_for_validator(self.state, validator_index as usize, signing_root, signature)?
            {
                self.sets.pq_das_bls_sets.push(check);
            } else {
                self.sets.invalid = true;
            }
        }
        Ok(())
    }

    /// Includes all signatures in `self.block.body.attestations` for verification.
    pub fn include_attestations<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_attestations_inner(block, ctxt, None)
    }

    fn include_attestations_inner<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        mut input: Option<&mut usize>,
    ) -> Result<()> {
        self.sets
            .sets
            .reserve(block.message().body().attestations_len());

        block
            .message()
            .body()
            .attestations()
            .try_for_each(|attestation| {
                if let (Some(input), AttestationRef::Izar(pq)) = (input.as_deref_mut(), attestation)
                {
                    *input = input.saturating_add(pq.signature.len());
                }
                let indexed_attestation = ctxt.get_indexed_attestation(self.state, attestation)?;

                if let IndexedAttestationRef::Izar(indexed_attestation) = indexed_attestation {
                    return self.include_indexed_attestation_izar(indexed_attestation);
                }
                if let IndexedAttestationRef::PqDas(indexed_attestation) = indexed_attestation {
                    return self.include_indexed_attestation_pq_das(indexed_attestation);
                }

                self.sets.push(indexed_attestation_signature_set(
                    self.state,
                    self.get_pubkey.clone(),
                    attestation
                        .signature()
                        .map_err(|_| BeaconStateError::IncorrectStateVariant)?,
                    indexed_attestation,
                    self.spec,
                )?);
                Ok(())
            })
    }

    /// Includes all signatures in `self.block.body.payload_attestations` for verification.
    pub fn include_payload_attestations<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        let Ok(payload_attestations) = block.message().body().payload_attestations() else {
            // Nothing to do pre-Gloas.
            return Ok(());
        };

        self.sets.sets.reserve(payload_attestations.len());

        payload_attestations
            .iter()
            .try_for_each(|payload_attestation| {
                let indexed_payload_attestation = ctxt.get_indexed_payload_attestation(
                    self.state,
                    payload_attestation,
                    self.spec,
                )?;

                self.sets.push(indexed_payload_attestation_signature_set(
                    self.state,
                    self.get_pubkey.clone(),
                    &payload_attestation.signature,
                    indexed_payload_attestation,
                    self.spec,
                )?);
                Ok(())
            })
    }

    /// Includes all signatures in `self.block.body.voluntary_exits` for verification.
    pub fn include_exits<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(voluntary_exits) = block.message().body().voluntary_exits_pq_das() {
            self.sets.pq_das = true;
            let current_epoch = self.state.current_epoch();
            for exit in voluntary_exits.iter() {
                let validator_index = exit.message.validator_index as usize;
                let validator = self.state.get_validator(validator_index)?;
                if validator.is_pq_validator(current_epoch) {
                    let domain = self.spec.compute_domain(
                        Domain::VoluntaryExit,
                        self.spec.pq_das_fork_version,
                        self.state.genesis_validators_root(),
                    );
                    let message = exit.message.signing_root(domain);
                    if let Some(xmss_sig) = exit.signature.as_xmss() {
                        self.sets.xmss_sets.push(XmssSignatureSet::owned(
                            validator.pq_pubkey_xmss(),
                            message,
                            xmss_sig,
                        ));
                    } else {
                        self.sets.invalid = true;
                    }
                } else {
                    let domain = self.spec.compute_domain(
                        Domain::VoluntaryExit,
                        self.spec.capella_fork_version,
                        self.state.genesis_validators_root(),
                    );
                    let message = exit.message.signing_root(domain);
                    if let Some(check) =
                        bls_check_for_validator(self.state, validator_index, message, &exit.signature)?
                    {
                        self.sets.pq_das_bls_sets.push(check);
                    } else {
                        self.sets.invalid = true;
                    }
                }
            }
            return Ok(());
        }

        let Ok(voluntary_exits) = block.message().body().voluntary_exits() else {
            // An Izar block has no voluntary exits.
            return Ok(());
        };

        self.sets.sets.reserve(voluntary_exits.len());

        voluntary_exits.iter().try_for_each(|exit| {
            let exit = exit_signature_set(self.state, self.get_pubkey.clone(), exit, self.spec)?;

            self.sets.push(exit);

            Ok(())
        })
    }

    /// Include the signature of the block's sync aggregate (if it exists) for verification.
    pub fn include_sync_aggregate<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(sync_aggregate) = block.message().body().sync_aggregate()
            && let Some(signature_set) = sync_aggregate_signature_set(
                &self.decompressor,
                sync_aggregate,
                block.slot(),
                block.parent_root(),
                self.state,
                self.spec,
            )?
        {
            self.sets.push(signature_set);
        }
        Ok(())
    }

    /// Include the signature of the block's BLS to execution changes for verification.
    pub fn include_bls_to_execution_changes<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        // To improve performance we might want to decompress the withdrawal pubkeys in parallel.
        if let Ok(bls_to_execution_changes) = block.message().body().bls_to_execution_changes() {
            for bls_to_execution_change in bls_to_execution_changes {
                self.sets.push(bls_execution_change_signature_set(
                    self.state,
                    bls_to_execution_change,
                    self.spec,
                )?);
            }
        }
        Ok(())
    }

    /// Include the signature of the block's execution payload bid.
    pub fn include_execution_payload_bid<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(signed_execution_payload_bid) =
            block.message().body().signed_execution_payload_bid_izar()
        {
            if let Some(signature_set) = execution_payload_bid_xmss_signature_set(
                self.state,
                signed_execution_payload_bid,
                self.spec,
            )? {
                self.sets.xmss_sets.push(signature_set);
            }
            return Ok(());
        }

        if let Ok(signed_execution_payload_bid) =
            block.message().body().signed_execution_payload_bid_pq_das()
        {
            self.sets.pq_das = true;
            let bid = &signed_execution_payload_bid.message;
            if bid.builder_index != types::consts::gloas::BUILDER_INDEX_SELF_BUILD {
                let bid_epoch = bid.slot.epoch(E::slots_per_epoch());
                let bid_fork = self.spec.fork_at_epoch(bid_epoch);
                let domain = self.spec.get_domain(
                    bid_epoch,
                    Domain::BeaconBuilder,
                    &bid_fork,
                    self.state.genesis_validators_root(),
                );
                let message = bid.signing_root(domain);
                let builder = self
                    .state
                    .get_builder(bid.builder_index)
                    .map_err(|_| SignatureSetError::BuilderUnknown(bid.builder_index))?;
                if builder.is_pq_builder(bid_epoch) {
                    if let Some(xmss_sig) = signed_execution_payload_bid.signature.as_xmss() {
                        self.sets.xmss_sets.push(XmssSignatureSet::owned(
                            builder.pq_pubkey_xmss(),
                            message,
                            xmss_sig,
                        ));
                    } else {
                        self.sets.invalid = true;
                    }
                } else if let Some(check) = bls_check_for_builder(
                    self.state,
                    bid.builder_index,
                    message,
                    &signed_execution_payload_bid.signature,
                )? {
                    self.sets.pq_das_bls_sets.push(check);
                } else {
                    self.sets.invalid = true;
                }
            }
            return Ok(());
        }

        if let Ok(signed_execution_payload_bid) =
            block.message().body().signed_execution_payload_bid()
        {
            // TODO(gloas): if we implement a global builder pubkey cache we need to inject it here
            if let Some(signature_set) = execution_payload_bid_signature_set(
                self.state,
                |builder_index| get_builder_pubkey_from_state(self.state, builder_index),
                signed_execution_payload_bid,
                self.spec,
            )? {
                self.sets.push(signature_set);
            }
        }
        Ok(())
    }

    /// Verify all the signatures that have been included in `self`, returning `true` if and only if
    /// all the signatures are valid.
    ///
    /// See `ParallelSignatureSets::verify` for more info.
    pub fn verify(self) -> Result<()> {
        self.verify_observed(&mut [])
    }

    pub fn verify_observed(self, ordinary: &mut [OrdinaryXmssStats]) -> Result<()> {
        if self.sets.verify_observed(ordinary) {
            Ok(())
        } else {
            Err(Error::SignatureInvalid)
        }
    }
}

impl<'a> ParallelSignatureSets<'a> {
    pub fn push(&mut self, set: SignatureSet<'a>) {
        self.sets.push(set);
    }

    /// Verify all the signatures that have been included in `self`, returning `true` if and only if
    /// all the signatures are valid.
    ///
    /// ## Notes
    ///
    /// Signature validation will take place in accordance to the [Faster verification of multiple
    /// BLS signatures](https://ethresear.ch/t/fast-verification-of-multiple-bls-signatures/5407)
    /// optimization proposed by Vitalik Buterin.
    ///
    /// It is not possible to know exactly _which_ signature is invalid here, just that
    /// _at least one_ was invalid.
    ///
    /// Blst library spreads the signature verification work across multiple available cores, so
    /// this function is already parallelized.
    ///
    /// The XMSS signatures of an Izar block are verified in parallel on the rayon pool that the
    /// caller runs in.
    #[must_use]
    pub fn verify(self) -> bool {
        self.verify_observed(&mut [])
    }

    fn verify_observed(self, ordinary: &mut [OrdinaryXmssStats]) -> bool {
        if self.invalid {
            return false;
        }
        // A block before Izar/PQ-DAS always has a BLS signature, and no signature set is not valid.
        let bls_valid = if (self.izar || self.pq_das) && self.sets.is_empty() {
            true
        } else {
            verify_signature_sets(self.sets.iter())
        };
        if !bls_valid {
            return false;
        }
        if !self.pq_das_bls_sets.is_empty() {
            let owned_sets: Vec<SignatureSet<'_>> = self
                .pq_das_bls_sets
                .iter()
                .map(|(pk, msg, sig)| SignatureSet::single_pubkey(sig, Cow::Borrowed(pk), *msg))
                .collect();
            if !verify_signature_sets(owned_sets.iter()) {
                return false;
            }
        }
        if ordinary.is_empty() {
            return verify_xmss_signature_sets(&self.xmss_sets);
        }
        if let [stats] = ordinary {
            stats.comparable = stats.range.len() == self.xmss_sets.len();
        }
        let result = self.xmss_sets.par_iter().enumerate().all(|(index, set)| {
            // The native set order, worker pool and short-circuit behaviour are unchanged.
            // Use the already contiguous per-block ordinary ranges to attribute begun positions.
            let range_index = ordinary.partition_point(|stats| stats.range.end <= index);
            let stats = ordinary
                .get(range_index)
                .filter(|stats| stats.range.contains(&index));
            if let Some(stats) = stats {
                stats.fresh.fetch_add(1, Ordering::Relaxed);
            }
            let valid = set.verify();
            if let (false, Some(stats)) = (valid, stats) {
                stats.failed.store(true, Ordering::Relaxed);
            }
            valid
        });
        if let [stats] = ordinary
            && stats.comparable
        {
            stats.finished = Some((SystemTime::now(), Instant::now()));
        }
        result
    }
}
