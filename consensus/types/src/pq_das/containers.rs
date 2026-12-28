use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use tree_hash_derive::TreeHash;
use typenum::U80;

use crate::{
    Address, AttestationData, BeaconBlockHeader, Epoch, EthSpec, ExecutionPayloadBid, ForkName,
    ForkVersionDecode, PayloadAttestationData, ProposerPreferences, Slot, VoluntaryExit,
    pq_das::{ConsensusSignature, ConsensusSignatures},
};

/// Secret-audited slot record stored in `BeaconStatePqDas.audited_slots`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct AuditedSlot {
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_count: u64,
    pub audited: bool,
}

/// EIP-8483 validator PQ registration request in `pq_das` (148 bytes: no `sweep_threshold`).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistrationRequestPqDas {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub validator_pubkey: PublicKeyBytes,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub pq_data: FixedVector<u8, U80>,
}

/// Canonical on-wire / pool / P2P `SingleAttestation` for `pq_das`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct SingleAttestationPqDas {
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub attester_index: u64,
    pub data: AttestationData,
    pub signature: ConsensusSignature,
}

impl SingleAttestationPqDas {
    pub fn to_indexed<E: EthSpec>(
        &self,
    ) -> Result<crate::IndexedAttestation<E>, ssz_types::Error> {
        Ok(crate::IndexedAttestation::PqDas(
            crate::IndexedAttestationPqDas {
                attesting_indices: vec![self.attester_index].try_into()?,
                data: self.data.clone(),
                signature: ConsensusSignatures::<E>::new(vec![self.signature.clone()])?,
            },
        ))
    }
}

/// Gossip-only payload timeliness attestation message in `pq_das`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct PayloadAttestationMessagePqDas {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub data: PayloadAttestationData,
    pub signature: ConsensusSignature,
}

/// Signed beacon block header in `pq_das`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct SignedBeaconBlockHeaderPqDas {
    pub message: BeaconBlockHeader,
    pub signature: ConsensusSignature,
}

/// Proposer slashing in `pq_das`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ProposerSlashingPqDas {
    pub signed_header_1: SignedBeaconBlockHeaderPqDas,
    pub signed_header_2: SignedBeaconBlockHeaderPqDas,
}

impl ProposerSlashingPqDas {
    pub fn proposer_index(&self) -> u64 {
        self.signed_header_1.message.proposer_index
    }
}

/// Signed voluntary exit in `pq_das`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct SignedVoluntaryExitPqDas {
    pub message: VoluntaryExit,
    pub signature: ConsensusSignature,
}

/// Signed ePBS execution payload bid in `pq_das`.
///
/// Self-built bids carry a 0-byte `ConsensusSignature`.
#[derive(TreeHash, Debug, Clone, Encode, Decode, Serialize, Deserialize, Educe)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[educe(PartialEq, Eq, Hash)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
pub struct SignedExecutionPayloadBidPqDas<E: EthSpec> {
    pub message: ExecutionPayloadBid<E>,
    pub signature: ConsensusSignature,
}

impl<E: EthSpec> SignedExecutionPayloadBidPqDas<E> {
    pub fn epoch(&self) -> Epoch {
        self.message.slot.epoch(E::slots_per_epoch())
    }

    pub fn slot(&self) -> Slot {
        self.message.slot
    }

    pub fn empty() -> Self {
        Self {
            message: ExecutionPayloadBid::default(),
            signature: ConsensusSignature::empty(),
        }
    }

    pub fn num_blobs_expected(&self) -> usize {
        self.message.blob_kzg_commitments.len()
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadBidPqDas<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.pq_das_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadBidPqDas: {fork_name}"
            )));
        }
        Self::from_ssz_bytes(bytes)
    }
}

/// Signed proposer preferences in `pq_das`.
#[derive(TreeHash, Debug, Clone, Encode, Decode, Serialize, Deserialize, Educe)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[educe(PartialEq, Eq, Hash)]
#[context_deserialize(ForkName)]
pub struct SignedProposerPreferencesPqDas {
    pub message: ProposerPreferences,
    pub signature: ConsensusSignature,
}

impl SignedProposerPreferencesPqDas {
    pub fn empty() -> Self {
        Self {
            message: ProposerPreferences::default(),
            signature: ConsensusSignature::empty(),
        }
    }
}
