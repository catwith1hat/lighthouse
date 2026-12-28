#![cfg(test)]

use crate::test_utils::*;
use crate::*;
use fixed_bytes::FixedBytesExtended;
use types::{AttestationData, Checkpoint, Epoch, Slot};

pub fn build_checkpoint(epoch_num: u64) -> Checkpoint {
    Checkpoint {
        epoch: Epoch::from(epoch_num),
        root: Hash256::zero(),
    }
}

pub fn attestation_data_builder(source: u64, target: u64) -> AttestationData {
    let source = build_checkpoint(source);
    let target = build_checkpoint(target);
    let index = 0u64;
    let slot = Slot::from(0u64);

    AttestationData {
        slot,
        index,
        beacon_block_root: Hash256::zero(),
        source,
        target,
    }
}

/// Create a signed attestation from `attestation`, assuming the default domain.
fn signed_att(attestation: &AttestationData) -> SignedAttestation {
    SignedAttestation::from_attestation(attestation, DEFAULT_DOMAIN)
}

#[test]
fn valid_empty_history() {
    StreamTest {
        cases: vec![Test::single(attestation_data_builder(2, 3))],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_genesis() {
    StreamTest {
        cases: vec![Test::single(attestation_data_builder(0, 0))],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_out_of_order_attestation() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(0, 3)),
            Test::single(attestation_data_builder(2, 5)),
            Test::single(attestation_data_builder(1, 4)),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_repeat_attestation() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(0, 1)),
            Test::single(attestation_data_builder(0, 1)).expect_same_data(),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_source_from_first_entry() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(6, 7)),
            Test::single(attestation_data_builder(6, 8)),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_multiple_validators_double_vote() {
    StreamTest {
        registered_validators: vec![pubkey(0), pubkey(1)],
        cases: vec![
            Test::with_pubkey(pubkey(0), attestation_data_builder(0, 1)),
            Test::with_pubkey(pubkey(1), attestation_data_builder(0, 1)),
        ],
    }
    .run()
}

#[test]
fn valid_vote_chain_repeat_first() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(0, 1)),
            Test::single(attestation_data_builder(1, 2)),
            Test::single(attestation_data_builder(2, 3)),
            Test::single(attestation_data_builder(0, 1)).expect_same_data(),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_vote_chain_repeat_middle() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(0, 1)),
            Test::single(attestation_data_builder(1, 2)),
            Test::single(attestation_data_builder(2, 3)),
            Test::single(attestation_data_builder(1, 2)).expect_same_data(),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_vote_chain_repeat_last() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(0, 1)),
            Test::single(attestation_data_builder(1, 2)),
            Test::single(attestation_data_builder(2, 3)),
            Test::single(attestation_data_builder(2, 3)).expect_same_data(),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn valid_multiple_validators_not_surrounding() {
    // Attestations that would be problematic if they came from the same validator, but are OK
    // coming from different validators.
    StreamTest {
        registered_validators: vec![pubkey(0), pubkey(1)],
        cases: vec![
            Test::with_pubkey(pubkey(0), attestation_data_builder(0, 10)),
            Test::with_pubkey(pubkey(0), attestation_data_builder(10, 20)),
            Test::with_pubkey(pubkey(1), attestation_data_builder(1, 9)),
            Test::with_pubkey(pubkey(1), attestation_data_builder(9, 21)),
        ],
    }
    .run()
}

#[test]
fn invalid_source_exceeds_target() {
    StreamTest {
        cases: vec![
            Test::single(attestation_data_builder(1, 0))
                .expect_invalid_att(InvalidAttestation::SourceExceedsTarget),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_unregistered_validator() {
    StreamTest {
        registered_validators: vec![],
        cases: vec![
            Test::single(attestation_data_builder(2, 3)).expect_result(Err(
                NotSafe::UnregisteredValidator(pubkey(DEFAULT_VALIDATOR_INDEX)),
            )),
        ],
    }
    .run()
}

#[test]
fn invalid_double_vote_diff_source() {
    let first = attestation_data_builder(0, 2);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(attestation_data_builder(1, 2))
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&first))),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_double_vote_diff_target() {
    let first = attestation_data_builder(0, 2);
    let mut second = attestation_data_builder(0, 2);
    second.target.root = Hash256::random();
    assert_ne!(first, second);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(second)
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&first))),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_double_vote_diff_data() {
    let first = attestation_data_builder(0, 2);
    let mut second = attestation_data_builder(0, 2);
    second.beacon_block_root = Hash256::random();
    assert_ne!(first, second);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(second)
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&first))),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_double_vote_diff_domain() {
    let first = attestation_data_builder(0, 2);
    let domain1 = Hash256::from_low_u64_le(1);
    let domain2 = Hash256::from_low_u64_le(2);

    StreamTest {
        cases: vec![
            Test::single(first.clone()).with_domain(domain1),
            Test::single(first.clone())
                .with_domain(domain2)
                .expect_invalid_att(InvalidAttestation::DoubleVote(
                    SignedAttestation::from_attestation(&first, domain1),
                )),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_double_vote_diff_source_multi() {
    let first = attestation_data_builder(0, 2);
    let second = attestation_data_builder(1, 3);
    let third = attestation_data_builder(2, 4);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(second.clone()),
            Test::single(third.clone()),
            Test::single(attestation_data_builder(1, 2))
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&first))),
            Test::single(attestation_data_builder(2, 3))
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&second))),
            Test::single(attestation_data_builder(3, 4))
                .expect_invalid_att(InvalidAttestation::DoubleVote(signed_att(&third))),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_surrounding_single() {
    let first = attestation_data_builder(2, 3);
    let second = attestation_data_builder(4, 5);
    let third = attestation_data_builder(6, 7);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(second.clone()),
            Test::single(third.clone()),
            Test::single(attestation_data_builder(1, 4)).expect_invalid_att(
                InvalidAttestation::NewSurroundsPrev {
                    prev: signed_att(&first),
                },
            ),
            Test::single(attestation_data_builder(3, 6)).expect_invalid_att(
                InvalidAttestation::NewSurroundsPrev {
                    prev: signed_att(&second),
                },
            ),
            Test::single(attestation_data_builder(5, 8)).expect_invalid_att(
                InvalidAttestation::NewSurroundsPrev {
                    prev: signed_att(&third),
                },
            ),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_surrounding_from_first_source() {
    let first = attestation_data_builder(2, 3);
    let second = attestation_data_builder(3, 4);
    StreamTest {
        cases: vec![
            Test::single(first),
            Test::single(second.clone()),
            Test::single(attestation_data_builder(2, 5)).expect_invalid_att(
                InvalidAttestation::NewSurroundsPrev {
                    prev: signed_att(&second),
                },
            ),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_surrounding_multiple_votes() {
    let first = attestation_data_builder(0, 1);
    let second = attestation_data_builder(1, 2);
    let third = attestation_data_builder(2, 3);
    StreamTest {
        cases: vec![
            Test::single(first),
            Test::single(second),
            Test::single(third.clone()),
            Test::single(attestation_data_builder(0, 4)).expect_invalid_att(
                InvalidAttestation::NewSurroundsPrev {
                    prev: signed_att(&third),
                },
            ),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_prev_surrounds_new() {
    let first = attestation_data_builder(0, 7);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(attestation_data_builder(1, 6)).expect_invalid_att(
                InvalidAttestation::PrevSurroundsNew {
                    prev: signed_att(&first),
                },
            ),
        ],
        ..StreamTest::default()
    }
    .run()
}

#[test]
fn invalid_prev_surrounds_new_multiple() {
    let first = attestation_data_builder(0, 4);
    let second = attestation_data_builder(1, 7);
    let third = attestation_data_builder(8, 10);
    StreamTest {
        cases: vec![
            Test::single(first.clone()),
            Test::single(second.clone()),
            Test::single(third.clone()),
            Test::single(attestation_data_builder(9, 9)).expect_invalid_att(
                InvalidAttestation::PrevSurroundsNew {
                    prev: signed_att(&third),
                },
            ),
            Test::single(attestation_data_builder(2, 6)).expect_invalid_att(
                InvalidAttestation::PrevSurroundsNew {
                    prev: signed_att(&second),
                },
            ),
            Test::single(attestation_data_builder(1, 2)).expect_invalid_att(
                InvalidAttestation::PrevSurroundsNew {
                    prev: signed_att(&first),
                },
            ),
        ],
        ..StreamTest::default()
    }
    .run()
}

mod pq_das_tests {
    use super::*;
    use bls::PublicKeyBytes;
    use tempfile::tempdir;

    fn open_db() -> (SlashingDatabase, PublicKeyBytes, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db = SlashingDatabase::create(&dir.path().join("slashing.sqlite")).unwrap();
        let pk = PublicKeyBytes::deserialize(&[0u8; 48]).unwrap();
        db.register_validator(pk).unwrap();
        (db, pk, dir)
    }

    fn cp(epoch: u64, byte: u8) -> Checkpoint {
        Checkpoint {
            epoch: Epoch::new(epoch),
            root: Hash256::repeat_byte(byte),
        }
    }

    fn sr(byte: u8) -> SigningRoot {
        Hash256::repeat_byte(byte).into()
    }

    #[test]
    fn pq_das_multi_epoch_round_allowed_and_clause_1_enforced() {
        let (db, pk, _dir) = open_db();
        let src = cp(8, 0x01);
        let tgt = cp(10, 0x02);

        // Fresh votes in att_epoch 10 and 11 for the same FFG round succeed.
        assert_eq!(
            db.check_and_insert_pq_das_attestation(&pk, Epoch::new(10), src, tgt, sr(0x10)),
            Ok(Safe::Valid)
        );
        assert_eq!(
            db.check_and_insert_pq_das_attestation(&pk, Epoch::new(11), src, tgt, sr(0x11)),
            Ok(Safe::Valid)
        );

        // Same att_epoch + same signing root is idempotent.
        assert_eq!(
            db.check_and_insert_pq_das_attestation(&pk, Epoch::new(10), src, tgt, sr(0x10)),
            Ok(Safe::SameData)
        );

        // Clause 1: same att_epoch + different signing root is rejected as DoubleVote.
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(&pk, Epoch::new(10), src, tgt, sr(0x99)),
            Err(NotSafe::InvalidAttestation(InvalidAttestation::DoubleVote(_)))
        ));
    }

    #[test]
    fn pq_das_clause_2_ffg_double_vote_rejected() {
        let (db, pk, _dir) = open_db();
        assert_eq!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(10),
                cp(8, 0x01),
                cp(10, 0x02),
                sr(0x10)
            ),
            Ok(Safe::Valid)
        );

        // Different target.root at same target.epoch in a later att_epoch.
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(11),
                cp(8, 0x01),
                cp(10, 0x03),
                sr(0x11)
            ),
            Err(NotSafe::InvalidAttestation(InvalidAttestation::DoubleVote(_)))
        ));

        // Different source at same target.epoch in a later att_epoch.
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(12),
                cp(9, 0x01),
                cp(10, 0x02),
                sr(0x12)
            ),
            Err(NotSafe::InvalidAttestation(InvalidAttestation::DoubleVote(_)))
        ));
    }

    #[test]
    fn pq_das_clause_3_surround_votes_including_legacy_boundary() {
        let (db, pk, _dir) = open_db();
        // Pre-existing legacy vote (source=2, target=5).
        let legacy = attestation_data_builder(2, 5);
        assert_eq!(
            db.with_transaction(|txn| db.check_and_insert_attestation(
                &pk,
                &legacy,
                DEFAULT_DOMAIN,
                txn
            )),
            Ok(Safe::Valid)
        );

        // New pq_das vote surrounds legacy vote (1 -> 6).
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(6),
                cp(1, 0x01),
                cp(6, 0x02),
                sr(0x60)
            ),
            Err(NotSafe::InvalidAttestation(
                InvalidAttestation::NewSurroundsPrev { .. }
            ))
        ));

        // Valid pq_das vote (5 -> 10).
        assert_eq!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(10),
                cp(5, 0x05),
                cp(10, 0x10),
                sr(0xaa)
            ),
            Ok(Safe::Valid)
        );

        // New pq_das vote surrounded by previous pq_das vote (6 -> 9).
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(11),
                cp(6, 0x06),
                cp(9, 0x09),
                sr(0xbb)
            ),
            Err(NotSafe::InvalidAttestation(
                InvalidAttestation::PrevSurroundsNew { .. }
            ))
        ));

        // New pq_das vote surrounds previous pq_das vote (4 -> 11).
        assert!(matches!(
            db.check_and_insert_pq_das_attestation(
                &pk,
                Epoch::new(12),
                cp(4, 0x04),
                cp(11, 0x11),
                sr(0xcc)
            ),
            Err(NotSafe::InvalidAttestation(
                InvalidAttestation::NewSurroundsPrev { .. }
            ))
        ));
    }
}
