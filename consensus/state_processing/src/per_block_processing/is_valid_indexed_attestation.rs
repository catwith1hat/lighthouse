use super::errors::{BlockOperationError, IndexedAttestationInvalid as Invalid};
use super::signature_sets::{get_pubkey_from_state, indexed_attestation_signature_set};
use super::xmss_signature_sets::{
    indexed_attestation_xmss_signature_sets, verify_xmss_signature_sets,
};
use crate::VerifySignatures;
use itertools::Itertools;
use typenum::Unsigned;
use types::*;

type Result<T> = std::result::Result<T, BlockOperationError<Invalid>>;

fn error(reason: Invalid) -> BlockOperationError<Invalid> {
    BlockOperationError::invalid(reason)
}

/// Verify an `IndexedAttestation`.
pub fn is_valid_indexed_attestation<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_attestation: IndexedAttestationRef<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<()> {
    let indices = indexed_attestation.attesting_indices_to_vec();

    // Verify that indices aren't empty
    verify!(!indices.is_empty(), Invalid::IndicesEmpty);

    // [New in Gloas:EIP7688] Gloas attesting indices have no type-level bound, so check the
    // spec's maximum here. Pre-Gloas attestation types already enforce an equal or tighter bound
    // in SSZ.
    let max_indices = if matches!(indexed_attestation, IndexedAttestationRef::PqDas(_)) {
        E::MaxValidatorsPerSlotPqDas::to_usize()
    } else {
        E::MaxValidatorsPerSlot::to_usize()
    };
    verify!(
        indices.len() <= max_indices,
        Invalid::IndicesExceedMaxLength {
            length: indices.len(),
            max: max_indices,
        }
    );

    // Check that indices are sorted and unique
    let check_sorted = |list: &[u64]| -> Result<()> {
        list.iter()
            .tuple_windows()
            .enumerate()
            .try_for_each(|(i, (x, y))| {
                if x < y {
                    Ok(())
                } else {
                    Err(error(Invalid::BadValidatorIndicesOrdering(i)))
                }
            })?;
        Ok(())
    };
    check_sorted(&indices)?;

    // [Modified in Izar] An Izar attestation has one XMSS signature for each index, in the same
    // order. Their number is checked whether or not `verify_signatures` is set.
    if let IndexedAttestationRef::Izar(indexed_attestation) = indexed_attestation {
        verify!(
            indexed_attestation.signature.len() == indices.len(),
            Invalid::SignatureCountMismatch {
                signatures: indexed_attestation.signature.len(),
                indices: indices.len(),
            }
        );
        if verify_signatures.is_true() {
            let signature_sets =
                indexed_attestation_xmss_signature_sets(state, indexed_attestation, spec)?;
            verify!(
                verify_xmss_signature_sets(&signature_sets),
                Invalid::BadSignature
            );
        }
        return Ok(());
    }

    // [Modified in PQ-DAS] A PQ-DAS attestation has one dual-mode `ConsensusSignature` for each
    // index, dispatched per-validator at `att_epoch`.
    if let IndexedAttestationRef::PqDas(indexed_attestation) = indexed_attestation {
        let validator_count = state.validators().len() as u64;
        if let Some(&highest_index) = indices.last() {
            verify!(
                highest_index < validator_count,
                Invalid::UnknownValidator(highest_index)
            );
        }
        verify!(
            indexed_attestation.signature.len() == indices.len(),
            Invalid::SignatureCountMismatch {
                signatures: indexed_attestation.signature.len(),
                indices: indices.len(),
            }
        );
        if verify_signatures.is_true() {
            verify!(
                super::pq_das::verify_indexed_attestation_signatures_pq_das(
                    state,
                    indexed_attestation,
                    spec,
                )?,
                Invalid::BadSignature
            );
        }
        return Ok(());
    }

    if verify_signatures.is_true() {
        verify!(
            indexed_attestation_signature_set(
                state,
                |i| get_pubkey_from_state(state, i),
                indexed_attestation
                    .signature()
                    .map_err(|_| BeaconStateError::IncorrectStateVariant)?,
                indexed_attestation,
                spec
            )?
            .verify(),
            Invalid::BadSignature
        );
    }

    Ok(())
}
