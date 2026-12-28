//! Dual-mode BLS / leanXMSS signing helpers for the `pq_das` fork.
//!
//! Attestations sign identical `AttestationData` (using `att_epoch = data.slot.epoch(SPE)` for the
//! domain, allowing multi-epoch Casper FFG rounds where `target.epoch <= att_epoch`) with BOTH
//! BLS and leanXMSS whenever a validator holds both keys, and enforce 3-clause `pq_das` slashing
//! protection atomically alongside the monotonic XMSS leaf counter.

use super::{
    Error, LighthouseValidatorStore,
    izar::{self, IzarSlashable, XMSS_REGISTRATION_LEAF},
    izar_work::WorkClass,
};
use bls::PublicKeyBytes;
use futures::{Stream, StreamExt, stream};
use signing_method::SignableMessage;
use slashing_protection::{NotSafe, Safe};
use slot_clock::SlotClock;
use std::sync::Arc;
use types::{
    AttestationData, BlindedPayload, ConsensusSignature, Domain, Epoch, EthSpec,
    PayloadAttestationData, PayloadAttestationMessagePqDas, ProposerPreferences,
    SignedProposerPreferencesPqDas, SignedRoot, SignedVoluntaryExitPqDas,
    SingleAttestationSubmissionPqDas, VoluntaryExit,
};
use validator_store::{AttestationToSign, IzarDuty, ValidatorStore};

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// Returns whether `validator_pubkey` is in post-quantum signing mode at `epoch`:
    /// - No `PqSigner` -> `false` (legacy BLS)
    /// - `PqSigner` without BLS `SigningMethod` -> `true` (PQ-native)
    /// - Both keys present -> `pq_activation_epoch <= epoch`
    pub(super) fn is_pq_das_validator_active(
        &self,
        validator_pubkey: &PublicKeyBytes,
        epoch: Epoch,
    ) -> bool {
        let validators = self.validators.read();
        let Some(validator) = validators.validator(validator_pubkey) else {
            return false;
        };
        if validator.pq_signer().is_none() {
            return false;
        }
        if !validator.has_signing_method() {
            return true;
        }
        validator
            .get_pq_activation_epoch()
            .is_some_and(|activation| epoch >= activation)
    }

    pub(super) fn check_pq_das_signing_epoch(&self, epoch: Epoch) -> Result<(), Error> {
        if self.spec.fork_name_at_epoch(epoch).pq_das_enabled() {
            Ok(())
        } else {
            Err(Error::Middleware(format!(
                "messages of epoch {epoch} are not in the pq_das fork"
            )))
        }
    }

    /// Sign a `pq_das` attestation in dual-signature mode (or BLS-only / PQ-only if the validator
    /// holds only one key). Uses `att_epoch = data.slot.epoch(SPE)` for the signing domain and
    /// accepts multi-epoch FFG rounds (`data.target.epoch <= att_epoch`).
    pub(super) async fn sign_pq_das_attestation_data(
        &self,
        validator_pubkey: PublicKeyBytes,
        attester_index: u64,
        committee_index: u64,
        data: &AttestationData,
    ) -> Result<SingleAttestationSubmissionPqDas, Error> {
        let att_epoch = data.slot.epoch(E::slots_per_epoch());
        self.check_pq_das_signing_epoch(att_epoch)?;
        if data.target.epoch > att_epoch || data.source.epoch > data.target.epoch {
            return Err(Error::Middleware(format!(
                "invalid pq_das attestation epochs: slot={}, att_epoch={att_epoch}, source={}, target={}",
                data.slot, data.source.epoch, data.target.epoch
            )));
        }
        if !self.doppelganger_protection_allows_signing(validator_pubkey) {
            return Err(Error::DoppelgangerProtected(validator_pubkey));
        }

        let (signing_method, pq_signer) = {
            let validators = self.validators.read();
            if validators.validator(&validator_pubkey).is_none() {
                return Err(Error::UnknownPubkey(validator_pubkey));
            }
            (
                validators.signing_method(&validator_pubkey),
                validators.pq_signer(&validator_pubkey),
            )
        };

        let signing_context = self.signing_context(Domain::BeaconAttester, att_epoch);
        let domain_hash = signing_context.domain_hash(&self.spec);
        let signing_root = data.signing_root(domain_hash);

        let xmss_bytes = if let Some(signer) = pq_signer {
            let signer = {
                // Re-run identity network validation as `doppelganger_checked_izar_signer` does.
                let _ = self.doppelganger_checked_izar_signer(validator_pubkey)?;
                signer
            };
            let duty = Arc::new(
                IzarDuty::new(true, data.slot, &self.slot_clock).map_err(Error::IzarDuty)?,
            );
            self.prepare_izar_xmss_key(signer.clone(), WorkClass::Live, duty.clone())
                .await?;
            let slashing_protection = self.slashing_protection.clone();
            let source = data.source;
            let target = data.target;
            let sig = self
                .run_izar_work(WorkClass::Live, duty, move |check| {
                    let xmss_key = signer.xmss_key().map_err(Error::SpecificError)?;
                    let xmss_public_key = signer.xmss_public_key();
                    let (first_leaf, last_leaf) = xmss_key.leaf_indices().into_inner();
                    let counter_leaves =
                        first_leaf.max(XMSS_REGISTRATION_LEAF.saturating_add(1))..=last_leaf;

                    let leaf_index = slashing_protection
                        .with_transaction(|txn| {
                            if let Err(error) = check() {
                                return Ok(Err(error));
                            }
                            let safe = slashing_protection
                                .check_and_insert_pq_das_attestation_txn(
                                    txn,
                                    &validator_pubkey,
                                    att_epoch,
                                    source,
                                    target,
                                    signing_root.into(),
                                )?;
                            if safe == Safe::SameData {
                                return Ok(Err(Error::SameData));
                            }
                            slashing_protection
                                .next_xmss_leaf(
                                    txn,
                                    &validator_pubkey,
                                    &xmss_public_key,
                                    counter_leaves,
                                    signing_root,
                                )
                                .map(Ok)
                        })
                        .map_err(Error::Slashable)??;
                    check()?;

                    let _timer = validator_metrics::start_timer_vec(
                        &validator_metrics::SIGNING_TIMES,
                        &[validator_metrics::LOCAL_IZAR_KEYSTORE],
                    );
                    signer
                        .sign(signing_root, leaf_index)
                        .map_err(Error::SpecificError)
                })
                .await?;
            Some(sig.as_bytes().to_vec())
        } else {
            None
        };

        let bls_bytes = if let Some(signing_method) = signing_method {
            // For BLS-only validators, run 3-clause slashing protection before signing.
            if xmss_bytes.is_none()
                && signing_method
                    .requires_local_slashing_protection(self.enable_web3signer_slashing_protection)
            {
                let slashing_protection = self.slashing_protection.clone();
                let source = data.source;
                let target = data.target;
                let safe = self
                    .task_executor
                    .spawn_blocking_handle(
                        move || {
                            slashing_protection.check_and_insert_pq_das_attestation(
                                &validator_pubkey,
                                att_epoch,
                                source,
                                target,
                                signing_root.into(),
                            )
                        },
                        "slashing_protect_pq_das_attestation",
                    )
                    .ok_or(Error::ExecutorError)?
                    .await
                    .map_err(|_| Error::ExecutorError)?
                    .map_err(Error::Slashable)?;
                if safe == Safe::SameData {
                    return Err(Error::SameData);
                }
            }
            let signature = signing_method
                .get_signature::<E, BlindedPayload<E>>(
                    SignableMessage::AttestationData(data),
                    signing_context,
                    &self.spec,
                    &self.task_executor,
                )
                .await?;
            Some(signature.serialize().to_vec())
        } else {
            None
        };

        SingleAttestationSubmissionPqDas::new(
            committee_index,
            attester_index,
            data.clone(),
            bls_bytes.as_deref(),
            xmss_bytes.as_deref(),
        )
        .map_err(|e| Error::Middleware(e.to_string()))
    }

    /// Sign a batch of `pq_das` attestations concurrently, yielding ready batches.
    pub(super) fn sign_pq_das_attestation_batch(
        self: Arc<Self>,
        attestations: Vec<AttestationToSign>,
    ) -> impl Stream<Item = Vec<SingleAttestationSubmissionPqDas>> + Send {
        let workers = self.izar_keys.workers;
        stream::iter(attestations)
            .map(move |attestation| {
                let store = self.clone();
                async move {
                    let AttestationToSign {
                        attester_index,
                        pubkey,
                        committee_index,
                        data,
                    } = attestation;
                    let result = store
                        .sign_pq_das_attestation_data(pubkey, attester_index, committee_index, &data)
                        .await;
                    if !matches!(result, Err(Error::SameData)) {
                        izar::record_izar_signing_result(
                            &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                            "attestation",
                            pubkey,
                            &result,
                        );
                    }
                    result.ok()
                }
            })
            .buffer_unordered(workers)
            .filter_map(std::future::ready)
            .ready_chunks(workers)
    }

    /// Sign a `pq_das` payload timeliness attestation message in dual BLS/leanXMSS mode.
    pub(super) async fn sign_pq_das_payload_attestation_data(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: PayloadAttestationData,
    ) -> Result<PayloadAttestationMessagePqDas, Error> {
        let signing_epoch = data.slot.epoch(E::slots_per_epoch());
        self.check_pq_das_signing_epoch(signing_epoch)?;
        let validator_index = self
            .validator_index(&validator_pubkey)
            .ok_or(Error::UnknownPubkey(validator_pubkey))?;
        let signature = if self.is_pq_das_validator_active(&validator_pubkey, signing_epoch) {
            let domain_hash = self
                .signing_context(Domain::PTCAttester, signing_epoch)
                .domain_hash(&self.spec);
            let sig = self
                .sign_izar(
                    validator_pubkey,
                    data.signing_root(domain_hash),
                    IzarSlashable::No,
                    Some(data.slot),
                )
                .await?;
            ConsensusSignature::from_xmss(&sig)
        } else {
            let msg = self.sign_payload_attestation(validator_pubkey, data.clone()).await?;
            ConsensusSignature::from_bls(&msg.signature)
        };
        Ok(PayloadAttestationMessagePqDas {
            validator_index,
            data,
            signature,
        })
    }

    /// Sign `pq_das` proposer preferences in dual BLS/leanXMSS mode.
    pub(super) async fn sign_pq_das_proposer_preferences_data(
        &self,
        validator_pubkey: PublicKeyBytes,
        preferences: ProposerPreferences,
    ) -> Result<SignedProposerPreferencesPqDas, Error> {
        let signing_epoch = preferences.proposal_slot.epoch(E::slots_per_epoch());
        self.check_pq_das_signing_epoch(signing_epoch)?;
        let signature = if self.is_pq_das_validator_active(&validator_pubkey, signing_epoch) {
            let domain_hash = self
                .signing_context(Domain::ProposerPreferences, signing_epoch)
                .domain_hash(&self.spec);
            let sig = self
                .sign_izar(
                    validator_pubkey,
                    preferences.signing_root(domain_hash),
                    IzarSlashable::No,
                    None,
                )
                .await?;
            ConsensusSignature::from_xmss(&sig)
        } else {
            let signed = self
                .sign_proposer_preferences(validator_pubkey, preferences.clone())
                .await?;
            ConsensusSignature::from_bls(&signed.signature)
        };
        Ok(SignedProposerPreferencesPqDas {
            message: preferences,
            signature,
        })
    }

    /// Sign a `pq_das` voluntary exit. PQ-active validators use `pq_das_fork_version` with
    /// leanXMSS; legacy BLS validators preserve EIP-7044 `capella_fork_version`.
    pub async fn sign_voluntary_exit_pq_das(
        &self,
        validator_pubkey: PublicKeyBytes,
        voluntary_exit: VoluntaryExit,
    ) -> Result<SignedVoluntaryExitPqDas, Error> {
        let signing_epoch = voluntary_exit.epoch;
        let signature = if self.is_pq_das_validator_active(&validator_pubkey, signing_epoch) {
            let domain = self.spec.compute_domain(
                Domain::VoluntaryExit,
                self.spec.pq_das_fork_version,
                self.genesis_validators_root,
            );
            let sig = self
                .sign_izar(
                    validator_pubkey,
                    voluntary_exit.signing_root(domain),
                    IzarSlashable::No,
                    None,
                )
                .await?;
            ConsensusSignature::from_xmss(&sig)
        } else {
            let signed = self
                .sign_voluntary_exit(validator_pubkey, voluntary_exit.clone())
                .await?;
            ConsensusSignature::from_bls(&signed.signature)
        };
        Ok(SignedVoluntaryExitPqDas {
            message: voluntary_exit,
            signature,
        })
    }
}

#[allow(dead_code)]
fn _assert_not_safe_used(_: NotSafe) {}
