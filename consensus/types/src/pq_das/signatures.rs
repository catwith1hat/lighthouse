use std::ops::{Deref, DerefMut};

use bls::Signature;
use context_deserialize::ContextDeserialize;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssz::{Decode, DecodeError, Encode};
use ssz_types::{ProgressiveVariableList, VariableList};
use tree_hash::{Hash256 as TreeHashRoot, PackedEncoding, TreeHash, TreeHashType};
use typenum::{Sum, U8, U16, U32, U64, U128, U256, U1024, U2048, Unsigned};

/// Type-level length `2264` (`XMSS_SIGNATURE_SIZE`), composed from powers of two because
/// `typenum::Const<2264>` does not implement `ToUInt`.
pub type XmssSignatureLimit = Sum<U2048, Sum<U128, Sum<U64, Sum<U16, U8>>>>;

/// Type-level length `1320` (`VRF_PROOF_SIZE`), composed from powers of two because
/// `typenum::Const<1320>` does not implement `ToUInt`.
pub type VrfProofLimit = Sum<U1024, Sum<U256, Sum<U32, U8>>>;

const _: () = assert!(<XmssSignatureLimit as Unsigned>::USIZE == XMSS_SIGNATURE_SIZE);
const _: () = assert!(<VrfProofLimit as Unsigned>::USIZE == VRF_PROOF_SIZE);
use xmss::XmssSignature;

use crate::{
    consts::pq_das::{BLS_SIGNATURE_SIZE, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE},
    core::EthSpec,
    fork::ForkName,
    pq::VrfProof,
};

/// A single unaggregated `pq_das` consensus signature (`ByteList[2264]`):
/// - 0 bytes for self-built ePBS bids
/// - 96 bytes (BLS) before a validator's `pq_activation_epoch`
/// - 2,264 bytes (`leanXMSS`) at or after it
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct ConsensusSignature(VariableList<u8, XmssSignatureLimit>);

impl ConsensusSignature {
    pub fn empty() -> Self {
        Self(VariableList::empty())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ssz_types::Error> {
        VariableList::new(bytes.to_vec()).map(Self)
    }

    pub fn from_bls(signature: &Signature) -> Self {
        Self(VariableList::new(signature.as_ssz_bytes()).expect("BLS signature fits in 2264 bytes"))
    }

    pub fn from_xmss(signature: &XmssSignature) -> Self {
        Self(VariableList::new(signature.as_bytes().to_vec()).expect("XMSS signature is 2264 bytes"))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_bls(&self) -> bool {
        self.0.len() == BLS_SIGNATURE_SIZE
    }

    pub fn is_xmss(&self) -> bool {
        self.0.len() == XMSS_SIGNATURE_SIZE
    }

    pub fn as_bls(&self) -> Option<Signature> {
        if !self.is_bls() {
            return None;
        }
        Signature::from_ssz_bytes(self.as_bytes()).ok()
    }

    pub fn as_xmss(&self) -> Option<XmssSignature> {
        if !self.is_xmss() {
            return None;
        }
        XmssSignature::from_bytes(self.as_bytes()).ok()
    }
}

impl Deref for ConsensusSignature {
    type Target = VariableList<u8, XmssSignatureLimit>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ConsensusSignature {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Serialize for ConsensusSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{}", hex::encode(self.as_bytes())))
    }
}

impl<'de> Deserialize<'de> for ConsensusSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let stripped = s
            .strip_prefix("0x")
            .ok_or_else(|| serde::de::Error::custom("ConsensusSignature must start with 0x"))?;
        let bytes = hex::decode(stripped).map_err(serde::de::Error::custom)?;
        Self::from_bytes(&bytes).map_err(|e| serde::de::Error::custom(format!("{e:?}")))
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for ConsensusSignature {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl Encode for ConsensusSignature {
    fn is_ssz_fixed_len() -> bool {
        <VariableList<u8, XmssSignatureLimit> as Encode>::is_ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        self.0.ssz_bytes_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.0.ssz_append(buf)
    }
}

impl Decode for ConsensusSignature {
    fn is_ssz_fixed_len() -> bool {
        <VariableList<u8, XmssSignatureLimit> as Decode>::is_ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        VariableList::from_ssz_bytes(bytes).map(Self)
    }
}

impl TreeHash for ConsensusSignature {
    fn tree_hash_type() -> TreeHashType {
        <VariableList<u8, XmssSignatureLimit> as TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        self.0.tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <VariableList<u8, XmssSignatureLimit> as TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> TreeHashRoot {
        self.0.tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for ConsensusSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let len = match u.int_in_range(0u8..=2)? {
            0 => 0,
            1 => BLS_SIGNATURE_SIZE,
            _ => XMSS_SIGNATURE_SIZE,
        };
        let mut bytes = vec![0u8; len];
        u.fill_buffer(&mut bytes)?;
        Ok(Self::from_bytes(&bytes).expect("length is within U2264"))
    }
}

/// Individual unaggregated signatures of a `pq_das` attestation in ascending validator index order.
pub type ConsensusSignatures<E> =
    ProgressiveVariableList<ConsensusSignature, <E as EthSpec>::MaxValidatorsPerSlotPqDas>;

/// Proposer RANDAO reveal in `pq_das` (`ByteList[1320]`):
/// - 96 bytes (BLS signature) before `pq_activation_epoch`
/// - 1,320 bytes (SSZ-encoded `VRFProof`) at or after it
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct RandaoRevealPqDas(VariableList<u8, VrfProofLimit>);

impl RandaoRevealPqDas {
    pub fn empty() -> Self {
        Self(VariableList::empty())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ssz_types::Error> {
        VariableList::new(bytes.to_vec()).map(Self)
    }

    pub fn from_bls(signature: &Signature) -> Self {
        Self(VariableList::new(signature.as_ssz_bytes()).expect("BLS signature fits in 1320 bytes"))
    }

    pub fn from_vrf(proof: &VrfProof) -> Self {
        Self(VariableList::new(proof.as_ssz_bytes()).expect("VRF proof is 1320 bytes"))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_bls(&self) -> bool {
        self.0.len() == BLS_SIGNATURE_SIZE
    }

    pub fn is_vrf(&self) -> bool {
        self.0.len() == VRF_PROOF_SIZE
    }

    pub fn as_bls(&self) -> Option<Signature> {
        if !self.is_bls() {
            return None;
        }
        Signature::from_ssz_bytes(self.as_bytes()).ok()
    }

    pub fn as_vrf(&self) -> Option<VrfProof> {
        if !self.is_vrf() {
            return None;
        }
        VrfProof::from_ssz_bytes(self.as_bytes()).ok()
    }
}

impl Deref for RandaoRevealPqDas {
    type Target = VariableList<u8, VrfProofLimit>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RandaoRevealPqDas {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Serialize for RandaoRevealPqDas {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{}", hex::encode(self.as_bytes())))
    }
}

impl<'de> Deserialize<'de> for RandaoRevealPqDas {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let stripped = s
            .strip_prefix("0x")
            .ok_or_else(|| serde::de::Error::custom("RandaoRevealPqDas must start with 0x"))?;
        let bytes = hex::decode(stripped).map_err(serde::de::Error::custom)?;
        Self::from_bytes(&bytes).map_err(|e| serde::de::Error::custom(format!("{e:?}")))
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for RandaoRevealPqDas {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl Encode for RandaoRevealPqDas {
    fn is_ssz_fixed_len() -> bool {
        <VariableList<u8, VrfProofLimit> as Encode>::is_ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        self.0.ssz_bytes_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.0.ssz_append(buf)
    }
}

impl Decode for RandaoRevealPqDas {
    fn is_ssz_fixed_len() -> bool {
        <VariableList<u8, VrfProofLimit> as Decode>::is_ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        VariableList::from_ssz_bytes(bytes).map(Self)
    }
}

impl TreeHash for RandaoRevealPqDas {
    fn tree_hash_type() -> TreeHashType {
        <VariableList<u8, VrfProofLimit> as TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        self.0.tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <VariableList<u8, VrfProofLimit> as TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> TreeHashRoot {
        self.0.tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for RandaoRevealPqDas {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let len = if u.arbitrary::<bool>()? {
            BLS_SIGNATURE_SIZE
        } else {
            VRF_PROOF_SIZE
        };
        let mut bytes = vec![0u8; len];
        u.fill_buffer(&mut bytes)?;
        Ok(Self::from_bytes(&bytes).expect("length is within U1320"))
    }
}

// Keep `context_deserialize` import satisfied if feature toggles vary.
#[allow(dead_code)]
fn _assert_traits() {
    fn check<T: ContextDeserialize<'static, ForkName>>() {}
    check::<ConsensusSignature>();
    check::<RandaoRevealPqDas>();
}
