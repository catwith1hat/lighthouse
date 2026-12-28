mod attester_slashing;
mod proposer_slashing;

pub use attester_slashing::{
    AttesterSlashing, AttesterSlashingBase, AttesterSlashingElectra, AttesterSlashingGloas,
    AttesterSlashingIzar, AttesterSlashingOnDisk, AttesterSlashingPqDas, AttesterSlashingRef,
    AttesterSlashingRefOnDisk,
};
pub use proposer_slashing::{ProposerSlashing, ProposerSlashingIzar};
