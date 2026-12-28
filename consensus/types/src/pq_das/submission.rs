use context_deserialize::ContextDeserialize;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssz_derive::{Decode, Encode};
use ssz_types::VariableList;
use tree_hash_derive::TreeHash;
use typenum::U96;

use crate::{
    AttestationData, ForkName,
    consts::pq_das::{BLS_SIGNATURE_SIZE, XMSS_SIGNATURE_SIZE},
    pq_das::{ConsensusSignature, SingleAttestationPqDas, signatures::XmssSignatureLimit},
};

/// Errors produced when validating or selecting a signature from a
/// [`SingleAttestationSubmissionPqDas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SingleAttestationSubmissionError {
    NoSignatureProvided,
    InvalidBlsSignatureLength(usize),
    InvalidXmssSignatureLength(usize),
    MissingXmssSignature,
    MissingBlsSignature,
}

impl std::fmt::Display for SingleAttestationSubmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSignatureProvided => {
                write!(f, "neither bls_signature nor xmss_signature was provided")
            }
            Self::InvalidBlsSignatureLength(len) => {
                write!(
                    f,
                    "invalid bls_signature byte length: got {len}, expected 0 or 96"
                )
            }
            Self::InvalidXmssSignatureLength(len) => {
                write!(
                    f,
                    "invalid xmss_signature byte length: got {len}, expected 0 or 2264"
                )
            }
            Self::MissingXmssSignature => {
                write!(f, "missing required xmss_signature for PQ-active validator")
            }
            Self::MissingBlsSignature => {
                write!(f, "missing required bls_signature for BLS-active validator")
            }
        }
    }
}

impl std::error::Error for SingleAttestationSubmissionError {}

/// VC-to-BN dual-signature attestation submission for `POST /eth/v2/beacon/pool/attestations`
/// under `Eth-Consensus-Version: pq_das`.
///
/// Matches `beacon-APIs` `PQDas.SingleAttestationSubmission`:
/// - JSON: `bls_signature` (96 B) and `xmss_signature` (2,264 B) are individually optional,
///   may both be present simultaneously, and at least one MUST be present.
/// - SSZ: `Container(committee_index: CommitteeIndex, attester_index: ValidatorIndex,
///   data: AttestationData, bls_signature: ByteList[96], xmss_signature: ByteList[2264])`
///   where 0 bytes means omitted.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Encode, Decode, TreeHash)]
pub struct SingleAttestationSubmissionPqDas {
    pub committee_index: u64,
    pub attester_index: u64,
    pub data: AttestationData,
    pub bls_signature: VariableList<u8, U96>,
    pub xmss_signature: VariableList<u8, XmssSignatureLimit>,
}

impl SingleAttestationSubmissionPqDas {
    /// Construct a `SingleAttestationSubmissionPqDas` from optional raw BLS (96 B) and XMSS
    /// (2,264 B) signature slices, validating lengths and requiring at least one signature.
    pub fn new(
        committee_index: u64,
        attester_index: u64,
        data: AttestationData,
        bls_bytes: Option<&[u8]>,
        xmss_bytes: Option<&[u8]>,
    ) -> Result<Self, SingleAttestationSubmissionError> {
        let bls_signature = match bls_bytes {
            Some(bytes) if bytes.len() == BLS_SIGNATURE_SIZE => {
                VariableList::new(bytes.to_vec()).expect("96 bytes fits in U96")
            }
            Some(bytes) => {
                return Err(SingleAttestationSubmissionError::InvalidBlsSignatureLength(
                    bytes.len(),
                ));
            }
            None => VariableList::empty(),
        };
        let xmss_signature = match xmss_bytes {
            Some(bytes) if bytes.len() == XMSS_SIGNATURE_SIZE => {
                VariableList::new(bytes.to_vec()).expect("2264 bytes fits in XmssSignatureLimit")
            }
            Some(bytes) => {
                return Err(SingleAttestationSubmissionError::InvalidXmssSignatureLength(
                    bytes.len(),
                ));
            }
            None => VariableList::empty(),
        };
        let submission = Self {
            committee_index,
            attester_index,
            data,
            bls_signature,
            xmss_signature,
        };
        submission.validate_syntactic()?;
        Ok(submission)
    }

    /// Syntactically validate signature lengths and ensure at least one signature is present.
    pub fn validate_syntactic(&self) -> Result<(), SingleAttestationSubmissionError> {
        let bls_len = self.bls_signature.len();
        if bls_len != 0 && bls_len != BLS_SIGNATURE_SIZE {
            return Err(SingleAttestationSubmissionError::InvalidBlsSignatureLength(
                bls_len,
            ));
        }
        let xmss_len = self.xmss_signature.len();
        if xmss_len != 0 && xmss_len != XMSS_SIGNATURE_SIZE {
            return Err(SingleAttestationSubmissionError::InvalidXmssSignatureLength(
                xmss_len,
            ));
        }
        if bls_len == 0 && xmss_len == 0 {
            return Err(SingleAttestationSubmissionError::NoSignatureProvided);
        }
        Ok(())
    }

    /// Select the single consensus-active signature for the validator's mode at `att_epoch`
    /// (`is_pq == is_pq_validator(state.validators[attester_index], att_epoch)`).
    ///
    /// Performs syntactic checks only; the non-selected signature is ignored and never
    /// cryptographically verified or broadcast.
    pub fn select_for_validator(
        &self,
        is_pq: bool,
    ) -> Result<SingleAttestationPqDas, SingleAttestationSubmissionError> {
        self.validate_syntactic()?;
        let signature = if is_pq {
            if self.xmss_signature.is_empty() {
                return Err(SingleAttestationSubmissionError::MissingXmssSignature);
            }
            ConsensusSignature::from_bytes(self.xmss_signature.as_ref())
                .expect("XMSS signature length validated to 2264 bytes")
        } else {
            if self.bls_signature.is_empty() {
                return Err(SingleAttestationSubmissionError::MissingBlsSignature);
            }
            ConsensusSignature::from_bytes(self.bls_signature.as_ref())
                .expect("BLS signature length validated to 96 bytes")
        };
        Ok(SingleAttestationPqDas {
            committee_index: self.committee_index,
            attester_index: self.attester_index,
            data: self.data.clone(),
            signature,
        })
    }
}

#[derive(Serialize)]
struct SubmissionJsonOut<'a> {
    #[serde(with = "serde_utils::quoted_u64")]
    committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    attester_index: u64,
    data: &'a AttestationData,
    #[serde(skip_serializing_if = "Option::is_none")]
    bls_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xmss_signature: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmissionJsonIn {
    #[serde(with = "serde_utils::quoted_u64")]
    committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    attester_index: u64,
    data: AttestationData,
    #[serde(default)]
    bls_signature: Option<String>,
    #[serde(default)]
    xmss_signature: Option<String>,
}

fn decode_optional_hex<N: typenum::Unsigned>(
    opt: Option<String>,
    field: &str,
    expected_len: usize,
) -> Result<VariableList<u8, N>, String> {
    let Some(s) = opt else {
        return Ok(VariableList::empty());
    };
    let stripped = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("{field} must start with 0x"))?;
    let bytes = hex::decode(stripped).map_err(|e| format!("invalid hex in {field}: {e}"))?;
    if bytes.len() != expected_len {
        return Err(format!(
            "invalid {field} byte length: got {}, expected {expected_len}",
            bytes.len()
        ));
    }
    VariableList::new(bytes).map_err(|e| format!("{field}: {e:?}"))
}

impl Serialize for SingleAttestationSubmissionPqDas {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bls_signature = (!self.bls_signature.is_empty())
            .then(|| format!("0x{}", hex::encode(self.bls_signature.as_ref())));
        let xmss_signature = (!self.xmss_signature.is_empty())
            .then(|| format!("0x{}", hex::encode(self.xmss_signature.as_ref())));
        SubmissionJsonOut {
            committee_index: self.committee_index,
            attester_index: self.attester_index,
            data: &self.data,
            bls_signature,
            xmss_signature,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SingleAttestationSubmissionPqDas {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = SubmissionJsonIn::deserialize(deserializer)?;
        let bls_signature =
            decode_optional_hex(raw.bls_signature, "bls_signature", BLS_SIGNATURE_SIZE)
                .map_err(serde::de::Error::custom)?;
        let xmss_signature =
            decode_optional_hex(raw.xmss_signature, "xmss_signature", XMSS_SIGNATURE_SIZE)
                .map_err(serde::de::Error::custom)?;
        let submission = Self {
            committee_index: raw.committee_index,
            attester_index: raw.attester_index,
            data: raw.data,
            bls_signature,
            xmss_signature,
        };
        submission
            .validate_syntactic()
            .map_err(serde::de::Error::custom)?;
        Ok(submission)
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for SingleAttestationSubmissionPqDas {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}
