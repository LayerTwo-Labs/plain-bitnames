use bitcoin::hashes::Hash as _;
use fallible_iterator::FallibleIterator as _;

use crate::{
    state::{
        Error,
        block::{
            connect, disconnect_tip_body, disconnect_tip_header, validate,
        },
        error,
        test::fresh_state,
    },
    types::{
        Address, BitName, BitNameDataUpdates, BitNameSeqId, BlockHash, Body,
        Coinbase, FilledOutput, FilledOutputContent, FilledTransaction, Hash,
        Header, InPoint, MerkleRoot, MutableBitNameData, OutPoint, OutPointKey,
        Output, OutputContent, Transaction, TxData, Txid, Update,
        authorization::{
            self, BatchVerificationContext, SigningKey, VerifyingKey,
        },
        constants,
        nonempty::{NonEmpty, nonempty},
        state::BitNameReservationPosition,
    },
};

fn header(
    prev_side_hash: Option<BlockHash>,
    merkle_root: MerkleRoot,
) -> Header {
    Header {
        merkle_root,
        prev_side_hash,
        prev_main_hash: bitcoin::BlockHash::from_byte_array([0; 32]),
    }
}

fn all_retained_updates() -> BitNameDataUpdates {
    BitNameDataUpdates {
        commitment: Update::Retain,
        socket_addr_v4: Update::Retain,
        socket_addr_v6: Update::Retain,
        paymail_fee_sats: Update::Retain,
        xpubkey: Update::Retain,
    }
}

fn filled_registration(
    address: Address,
    bitname: BitName,
    revealed_nonce: Hash,
    reservation_txid: Txid,
    bitname_data: MutableBitNameData,
) -> FilledTransaction {
    let commitment: Hash =
        blake3::keyed_hash(&revealed_nonce, &bitname.0).into();
    let reservation_outpoint = OutPoint::Regular {
        txid: reservation_txid,
        vout: 0,
    };
    let mut transaction = Transaction::new(
        vec![reservation_outpoint].into(),
        vec![Output::new(address, OutputContent::BitName)].into(),
    );
    transaction.data = Some(TxData::BitNameRegistration {
        name_hash: bitname,
        revealed_nonce,
        bitname_data: Box::new(bitname_data),
    });
    FilledTransaction {
        transaction,
        spent_utxos: vec![FilledOutput::new(
            address,
            FilledOutputContent::BitNameReservation(
                reservation_txid,
                commitment,
            ),
        )],
    }
}

#[test]
fn disconnect_bitname_data_update() -> anyhow::Result<()> {
    let (_temp_dir, env, state) =
        fresh_state("disconnect_bitname_data_update")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);

    let signing_key = SigningKey::new(&mut rng);
    let verifying_key = VerifyingKey::from(&signing_key);
    let address = authorization::get_address(verifying_key);

    let name_hash: Hash = [1; 32];
    let revealed_nonce: Hash = [2; 32];
    let commitment: Hash =
        blake3::keyed_hash(&revealed_nonce, &name_hash).into();
    let reservation_txid = [3; 32].into();
    let bitname = BitName(name_hash);
    let bitname_outpoint = OutPoint::Regular {
        txid: [5; 32].into(),
        vout: 0,
    };

    {
        let mut rwtxn = env.write_txn()?;
        let () = state.bitnames.put_reservation(
            &mut rwtxn,
            &reservation_txid,
            &commitment,
            BitNameReservationPosition {
                mainchain: 0,
                sidechain: 0,
                tx_index: 0,
            },
        )?;
        let registration_tx = Transaction {
            inputs: vec![OutPoint::Regular {
                txid: reservation_txid,
                vout: 0,
            }]
            .into(),
            outputs: Vec::new().into(),
            memo: Vec::new(),
            data: Some(TxData::BitNameRegistration {
                name_hash: bitname,
                revealed_nonce,
                bitname_data: Box::new(MutableBitNameData::default()),
            }),
        };
        let registration_filled = crate::types::FilledTransaction {
            transaction: registration_tx,
            spent_utxos: vec![FilledOutput {
                address,
                content: FilledOutputContent::BitNameReservation(
                    reservation_txid,
                    commitment,
                ),
                memo: Vec::new(),
            }],
        };
        let () = state.bitnames.apply_registration(
            &mut rwtxn,
            &registration_filled,
            bitname,
            &MutableBitNameData::default(),
            0,
            None,
        )?;
        let seq = state.bitnames.next_seq(&rwtxn)?;
        anyhow::ensure!(seq == BitNameSeqId::new(1));
        let bitname_output = FilledOutput {
            address,
            content: FilledOutputContent::BitName(bitname),
            memo: Vec::new(),
        };
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from_outpoint(&bitname_outpoint),
            &bitname_output,
        )?;
        let () = state.bitnames.put_bitname_outpoint(
            &mut rwtxn,
            &bitname_outpoint,
            &bitname_output,
        )?;
        rwtxn.commit()?;
    }

    let genesis_body = Body {
        coinbase: Coinbase::default(),
        transactions: Vec::new(),
        authorizations: Vec::new(),
    };
    let genesis_merkle_root = Body::compute_merkle_root::<FilledTransaction>(
        &genesis_body.coinbase,
        &[],
        &genesis_body.authorizations,
    )?;
    let genesis_header = header(None, genesis_merkle_root);
    {
        let mut rwtxn = env.write_txn()?;
        connect(&state, &mut rwtxn, &genesis_header, &genesis_body, 0)?;
        rwtxn.commit()?;
    }

    let mut updates = all_retained_updates();
    updates.commitment = Update::Set([9; 32]);
    let update_tx = Transaction {
        inputs: vec![bitname_outpoint].into(),
        outputs: vec![Output::new(address, OutputContent::BitName)].into(),
        memo: Vec::new(),
        data: Some(TxData::BitNameUpdate(Box::new(updates))),
    };
    let filled_update_tx = {
        let rotxn = env.read_txn()?;
        state.fill_transaction(&rotxn, &update_tx)?
    };
    let authorized_update = authorization::authorize(
        &mut rng,
        &[(address, &signing_key)],
        update_tx,
    )?;
    let update_body = Body::new(vec![authorized_update], Coinbase::default());
    let update_merkle_root = Body::compute_merkle_root(
        &update_body.coinbase,
        &[filled_update_tx],
        &update_body.authorizations,
    )?;
    let update_header = header(Some(genesis_header.hash()), update_merkle_root);
    let main_height = 9999;

    {
        let rotxn = env.read_txn()?;
        validate(
            &batch_verification_ctxt,
            &state,
            &rotxn,
            &update_header,
            main_height,
            &update_body,
        )?;
    }
    {
        let mut rwtxn = env.write_txn()?;
        connect(
            &state,
            &mut rwtxn,
            &update_header,
            &update_body,
            main_height,
        )?;
        rwtxn.commit()?;
    }

    let mut rwtxn = env.write_txn()?;
    let () =
        disconnect_tip_body(&state, &mut rwtxn, &update_header, &update_body)?;
    Ok(())
}

#[test]
fn bitname_maturity_boundaries() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("bitname_maturity")?;
    let address = Address::ALL_ZEROS;
    let reservation_txid = Txid([1; 32]);
    let commitment = [2; 32];
    {
        let mut rwtxn = env.write_txn()?;
        state.bitnames.put_reservation(
            &mut rwtxn,
            &reservation_txid,
            &commitment,
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 0,
            },
        )?;
        rwtxn.commit()?;
    }
    let reservation = FilledOutput::new(
        address,
        FilledOutputContent::BitNameReservation(reservation_txid, commitment),
    );
    let reservation_outpoint = OutPoint::Regular {
        txid: reservation_txid,
        vout: 0,
    };
    let reservation_transfer = FilledTransaction {
        transaction: Transaction::new(
            vec![reservation_outpoint].into(),
            vec![Output::new(address, OutputContent::BitNameReservation)]
                .into(),
        ),
        spent_utxos: vec![reservation],
    };
    let bitname = BitName([3; 32]);
    let registration_reservation_txid = Txid([4; 32]);
    let registration = filled_registration(
        address,
        bitname,
        [5; 32],
        registration_reservation_txid,
        MutableBitNameData::default(),
    );
    {
        let mut rwtxn = env.write_txn()?;
        state.bitnames.put_reservation(
            &mut rwtxn,
            &registration_reservation_txid,
            registration.spent_utxos[0]
                .reservation_commitment()
                .unwrap(),
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 0,
            },
        )?;
        rwtxn.commit()?;
    }
    {
        let rotxn = env.read_txn()?;
        state.validate_filled_transaction(
            &rotxn,
            101,
            &reservation_transfer,
        )?;
        let err = state
            .validate_filled_transaction(&rotxn, 101, &registration)
            .expect_err(
                "an immature reservation must not be used for registration",
            );
        anyhow::ensure!(matches!(
            err,
            Error::ImmatureOutPoint(
                error::ImmatureOutPoint::BitNameReservation
            )
        ));
    }
    {
        let mut rwtxn = env.write_txn()?;
        state.height.put(&mut rwtxn, &(), &0)?;
        rwtxn.commit()?;
    }
    {
        let rotxn = env.read_txn()?;
        state.validate_filled_transaction(&rotxn, 101, &registration)?;
        state.validate_filled_transaction(
            &rotxn,
            101,
            &reservation_transfer,
        )?;
        state.validate_filled_transaction(
            &rotxn,
            100 + constants::MAX_RESERVATION_AGE,
            &reservation_transfer,
        )?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                100 + constants::MAX_RESERVATION_AGE + 1,
                &reservation_transfer,
            )
            .expect_err(
                "a reservation must expire after the max reservation age",
            );
        anyhow::ensure!(matches!(
            err,
            Error::BitNameReservationExpired { txid } if txid == reservation_txid
        ));
    }

    {
        let mut rwtxn = env.write_txn()?;
        let () = state.bitnames.apply_registration(
            &mut rwtxn,
            &registration,
            bitname,
            &MutableBitNameData::default(),
            0,
            None,
        )?;
        rwtxn.commit()?;
    }
    let bitname_outpoint = OutPoint::Regular {
        txid: registration.txid(),
        vout: 0,
    };
    let bitname_transfer = FilledTransaction {
        transaction: Transaction::new(
            vec![bitname_outpoint].into(),
            vec![Output::new(address, OutputContent::BitName)].into(),
        ),
        spent_utxos: vec![FilledOutput::new(
            address,
            FilledOutputContent::BitName(bitname),
        )],
    };
    let rotxn = env.read_txn()?;
    let err = state
        .validate_filled_transaction(
            &rotxn,
            100 + constants::MAX_RESERVATION_AGE,
            &bitname_transfer,
        )
        .expect_err("an immature registration must not be spendable");
    anyhow::ensure!(matches!(
        err,
        Error::ImmatureOutPoint(error::ImmatureOutPoint::BitNameRegistration)
    ));
    state.validate_filled_transaction(
        &rotxn,
        100 + constants::MAX_RESERVATION_AGE + 1,
        &bitname_transfer,
    )?;
    Ok(())
}

#[test]
fn expired_reservation_pruning_roundtrip() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("reservation_pruning")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);
    let signing_key = SigningKey::new(&mut rng);
    let address = authorization::get_address(VerifyingKey::from(&signing_key));
    let reservation_txid = Txid([1; 32]);
    let commitment = [2; 32];
    let position = BitNameReservationPosition {
        mainchain: 0,
        sidechain: 0,
        tx_index: 0,
    };
    let outpoint = OutPoint::Regular {
        txid: reservation_txid,
        vout: 0,
    };
    let output = FilledOutput::new(
        address,
        FilledOutputContent::BitNameReservation(reservation_txid, commitment),
    );
    {
        let mut rwtxn = env.write_txn()?;
        state
            .utxos
            .put(&mut rwtxn, &OutPointKey::from(&outpoint), &output)?;
        let () = state.bitnames.put_reservation(
            &mut rwtxn,
            &reservation_txid,
            &commitment,
            position,
        )?;
        let () = state.bitnames.put_reservation_outpoint_at_initial_height(
            &mut rwtxn, &outpoint, &output,
        )?;
        rwtxn.commit()?;
    }

    let transfer = Transaction::new(
        vec![outpoint].into(),
        vec![Output::new(address, OutputContent::BitNameReservation)].into(),
    );
    let filled_transfer = FilledTransaction {
        transaction: transfer,
        spent_utxos: vec![output.clone()],
    };
    let authorized_transfer = authorization::authorize(
        &mut rng,
        &[(address, &signing_key)],
        filled_transfer.transaction.clone(),
    )?;
    let transfer_body =
        Body::new(vec![authorized_transfer], Coinbase::default());
    let transfer_merkle_root = Body::compute_merkle_root(
        &transfer_body.coinbase,
        std::slice::from_ref(&filled_transfer),
        &transfer_body.authorizations,
    )?;
    let transfer_header = header(None, transfer_merkle_root);
    let transferred_outpoint = OutPoint::Regular {
        txid: filled_transfer.txid(),
        vout: 0,
    };

    let prune_body = Body {
        coinbase: Coinbase::default(),
        transactions: Vec::new(),
        authorizations: Vec::new(),
    };
    let prune_merkle_root = Body::compute_merkle_root::<FilledTransaction>(
        &prune_body.coinbase,
        &[],
        &prune_body.authorizations,
    )?;
    let prune_header = header(Some(transfer_header.hash()), prune_merkle_root);

    let mut rwtxn = env.write_txn()?;
    let () = state.apply_block(
        &mut rwtxn,
        &batch_verification_ctxt,
        &transfer_header,
        0,
        &transfer_body,
    )?;
    anyhow::ensure!(
        state
            .utxos
            .try_get(&rwtxn, &OutPointKey::from(&outpoint))?
            .is_none()
    );
    anyhow::ensure!(
        state
            .utxos
            .try_get(&rwtxn, &OutPointKey::from(&transferred_outpoint))?
            == Some(output.clone())
    );
    anyhow::ensure!(
        state
            .bitnames
            .reservation_outpoints_through_initial_mainchain_height(&rwtxn, 0)?
            .collect::<Vec<_>>()?
            == vec![transferred_outpoint]
    );

    state.apply_block(
        &mut rwtxn,
        &batch_verification_ctxt,
        &prune_header,
        constants::MAX_RESERVATION_AGE,
        &prune_body,
    )?;
    anyhow::ensure!(
        state
            .utxos
            .try_get(&rwtxn, &OutPointKey::from(&transferred_outpoint))?
            .is_none()
    );
    anyhow::ensure!(
        state
            .bitnames
            .try_get_reservation_heights(&rwtxn, &reservation_txid)?
            .is_none()
    );
    anyhow::ensure!(
        state
            .bitnames
            .reservation_outpoints_through_initial_mainchain_height(&rwtxn, 0)?
            .next()?
            .is_none()
    );

    let () =
        disconnect_tip_body(&state, &mut rwtxn, &prune_header, &prune_body)?;
    let () = disconnect_tip_header(&state, &mut rwtxn, &prune_header)?;
    anyhow::ensure!(
        state
            .utxos
            .try_get(&rwtxn, &OutPointKey::from(&transferred_outpoint))?
            == Some(output.clone())
    );
    anyhow::ensure!(
        state
            .bitnames
            .reservation_outpoints_through_initial_mainchain_height(&rwtxn, 0)?
            .collect::<Vec<_>>()?
            == vec![transferred_outpoint]
    );

    let () = disconnect_tip_body(
        &state,
        &mut rwtxn,
        &transfer_header,
        &transfer_body,
    )?;
    let () = disconnect_tip_header(&state, &mut rwtxn, &transfer_header)?;
    anyhow::ensure!(
        state.utxos.try_get(&rwtxn, &OutPointKey::from(&outpoint))?
            == Some(output)
    );
    anyhow::ensure!(
        state
            .utxos
            .try_get(&rwtxn, &OutPointKey::from(&transferred_outpoint))?
            .is_none()
    );
    anyhow::ensure!(
        state
            .bitnames
            .try_get_reservation_heights(&rwtxn, &reservation_txid)?
            == Some(position)
    );
    anyhow::ensure!(
        state
            .bitnames
            .reservation_outpoints_through_initial_mainchain_height(&rwtxn, 0)?
            .collect::<Vec<_>>()?
            == vec![outpoint]
    );
    Ok(())
}

#[test]
fn registration_challenge_roundtrip() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("registration_challenge")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);
    let signing_key = SigningKey::new(&mut rng);
    let address = authorization::get_address(VerifyingKey::from(&signing_key));
    let bitname = BitName([1; 32]);
    let initial_data = MutableBitNameData {
        commitment: Some([9; 32]),
        ..Default::default()
    };
    let challenge_data = MutableBitNameData {
        commitment: Some([8; 32]),
        ..Default::default()
    };
    let older = filled_registration(
        address,
        bitname,
        [2; 32],
        Txid([2; 32]),
        challenge_data.clone(),
    );
    let newer = filled_registration(
        address,
        bitname,
        [3; 32],
        Txid([3; 32]),
        initial_data.clone(),
    );
    let incumbent_outpoint = OutPoint::Regular {
        txid: Txid([4; 32]),
        vout: 0,
    };
    let incumbent_output =
        FilledOutput::new(address, FilledOutputContent::BitName(bitname));
    let initial_seq_id = {
        let mut rwtxn = env.write_txn()?;
        let () = state.bitnames.put_reservation(
            &mut rwtxn,
            older.spent_utxos[0].reservation_data().unwrap().0,
            older.spent_utxos[0].reservation_commitment().unwrap(),
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 0,
            },
        )?;
        let () = state.bitnames.put_reservation(
            &mut rwtxn,
            newer.spent_utxos[0].reservation_data().unwrap().0,
            newer.spent_utxos[0].reservation_commitment().unwrap(),
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 1,
            },
        )?;
        let () = state.bitnames.apply_registration(
            &mut rwtxn,
            &newer,
            bitname,
            &initial_data,
            1,
            None,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&incumbent_outpoint),
            &incumbent_output,
        )?;
        let () = state.bitnames.put_bitname_outpoint(
            &mut rwtxn,
            &incumbent_outpoint,
            &incumbent_output,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&older.transaction.inputs.0[0]),
            &older.spent_utxos[0],
        )?;
        state.bitnames.put_reservation_outpoint_at_initial_height(
            &mut rwtxn,
            &older.transaction.inputs.0[0],
            &older.spent_utxos[0],
        )?;
        state.height.put(&mut rwtxn, &(), &1)?;
        state.tip.put(&mut rwtxn, &(), &[5; 32].into())?;
        let seq_id = state.bitnames.get_bitname(&rwtxn, &bitname)?.seq_id;
        rwtxn.commit()?;
        seq_id
    };

    let too_new = filled_registration(
        address,
        bitname,
        [6; 32],
        Txid([6; 32]),
        MutableBitNameData::default(),
    );
    {
        let mut rwtxn = env.write_txn()?;
        let () = state.bitnames.put_reservation(
            &mut rwtxn,
            too_new.spent_utxos[0].reservation_data().unwrap().0,
            too_new.spent_utxos[0].reservation_commitment().unwrap(),
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 2,
            },
        )?;
        let err = state
            .validate_bitnames(&rwtxn, 102, &too_new)
            .expect_err("a newer reservation must not replace a registration");
        anyhow::ensure!(matches!(
            err,
            Error::BitNameReservationNotOlder { name_hash } if name_hash == bitname
        ));
    }

    let authorized = authorization::authorize(
        &mut rng,
        &[(address, &signing_key)],
        older.transaction.clone(),
    )?;
    let body = Body::new(vec![authorized], Coinbase::default());
    let merkle_root = Body::compute_merkle_root(
        &body.coinbase,
        std::slice::from_ref(&older),
        &body.authorizations,
    )?;
    let header = header(Some([5; 32].into()), merkle_root);
    {
        let rotxn = env.read_txn()?;
        validate(
            &batch_verification_ctxt,
            &state,
            &rotxn,
            &header,
            102,
            &body,
        )?;
    }
    {
        let mut rwtxn = env.write_txn()?;
        connect(&state, &mut rwtxn, &header, &body, 102)?;
        let incumbent_key = OutPointKey::from(&incumbent_outpoint);
        anyhow::ensure!(state.utxos.try_get(&rwtxn, &incumbent_key)?.is_none());
        let incumbent_stxo = state
            .stxos
            .try_get(&rwtxn, &incumbent_key)?
            .expect("the invalidated incumbent should have an STXO");
        anyhow::ensure!(
            incumbent_stxo.inpoint
                == InPoint::Regular {
                    txid: older.txid(),
                    vin: 0,
                }
        );
        anyhow::ensure!(
            state.bitnames.try_get_bitname_outpoint(&rwtxn, &bitname)?
                == Some(OutPoint::Regular {
                    txid: older.txid(),
                    vout: 0,
                })
        );
        let current = state.bitnames.get_bitname(&rwtxn, &bitname)?;
        anyhow::ensure!(current.seq_id == initial_seq_id);
        anyhow::ensure!(
            current.reservation_positions.latest().data
                == Some(BitNameReservationPosition {
                    mainchain: 100,
                    sidechain: 0,
                    tx_index: 0,
                })
        );
        anyhow::ensure!(
            current.current().mutable_data.commitment
                == challenge_data.commitment
        );
        anyhow::ensure!(
            state.bitnames.next_seq(&rwtxn)? == initial_seq_id.next()
        );
        rwtxn.commit()?;
    }
    {
        let mut rwtxn = env.write_txn()?;
        let () = disconnect_tip_body(&state, &mut rwtxn, &header, &body)?;
        let incumbent_key = OutPointKey::from(&incumbent_outpoint);
        anyhow::ensure!(
            state.utxos.try_get(&rwtxn, &incumbent_key)?
                == Some(incumbent_output)
        );
        anyhow::ensure!(state.stxos.try_get(&rwtxn, &incumbent_key)?.is_none());
        anyhow::ensure!(
            state.bitnames.try_get_bitname_outpoint(&rwtxn, &bitname)?
                == Some(incumbent_outpoint)
        );
        let current = state.bitnames.get_bitname(&rwtxn, &bitname)?;
        anyhow::ensure!(current.seq_id == initial_seq_id);
        anyhow::ensure!(
            current.reservation_positions.latest().data
                == Some(BitNameReservationPosition {
                    mainchain: 100,
                    sidechain: 0,
                    tx_index: 1,
                })
        );
        anyhow::ensure!(
            current.current().mutable_data.commitment
                == initial_data.commitment
        );
        anyhow::ensure!(
            state.bitnames.try_get_reservation_heights(
                &rwtxn,
                older.spent_utxos[0].reservation_data().unwrap().0,
            )? == Some(BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 0,
            })
        );
        anyhow::ensure!(
            state
                .bitnames
                .reservation_outpoints_through_initial_mainchain_height(
                    &rwtxn, 100
                )?
                .collect::<Vec<_>>()?
                == vec![older.transaction.inputs.0[0]]
        );
    }
    Ok(())
}

fn sign_batch_icann(
    rng: &mut impl authorization::rand_core::CryptoRng,
    signing_key: &SigningKey,
    inputs: Vec<OutPoint>,
    outputs: Vec<Output>,
    plain_names: NonEmpty<String>,
) -> Transaction {
    let inputs: crate::types::transaction::Inputs<OutPoint> = inputs.into();
    let outputs: crate::types::transaction::Outputs = outputs.into();
    let msg_hash = crate::types::BatchIcannRegistrationData::msg_hash(
        &inputs,
        &outputs,
        &plain_names,
    );
    let signature = authorization::sign(
        rng,
        signing_key,
        authorization::Dst::Arbitrary,
        &msg_hash,
    );
    Transaction {
        inputs,
        outputs,
        memo: Vec::new(),
        data: Some(TxData::BatchIcann(
            crate::types::BatchIcannRegistrationData {
                plain_names,
                signature: Box::new(signature),
            },
        )),
    }
}

fn name_hash(plain_name: &str) -> BitName {
    BitName(Hash::from(blake3::hash(plain_name.as_bytes())))
}

#[test]
fn batch_icann_claim_seize_reclaim_and_rollback() -> anyhow::Result<()> {
    let (_temp_dir, env, state) =
        fresh_state("batch_icann_claim_seize_reclaim")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);

    let squatter_key = SigningKey::new(&mut rng);
    let squatter_addr =
        authorization::get_address(VerifyingKey::from(&squatter_key));
    let funder_key = SigningKey::new(&mut rng);
    let funder_addr =
        authorization::get_address(VerifyingKey::from(&funder_key));
    let addr_fresh = Address([1; 20]);
    let addr_seized = Address([2; 20]);
    let addr_reclaimed = Address([3; 20]);

    let squatted_name = "squatted.com";
    let fresh_name = "fresh.org";
    let squatted_hash = name_hash(squatted_name);
    let fresh_hash = name_hash(fresh_name);

    // Connect empty genesis block at prev_main_height = 100.
    let genesis_body = Body {
        coinbase: Coinbase::default(),
        transactions: Vec::new(),
        authorizations: Vec::new(),
    };
    let genesis_merkle_root = Body::compute_merkle_root::<FilledTransaction>(
        &genesis_body.coinbase,
        &[],
        &genesis_body.authorizations,
    )?;
    let genesis_header = header(None, genesis_merkle_root);
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &genesis_header,
            100,
            &genesis_body,
        )?;
        rwtxn.commit()?;
    }

    // Seed an immature squatted registration with populated MutableBitNameData
    // and two funding UTXOs for the batch ICANN transactions.
    let squatter_data = MutableBitNameData {
        commitment: Some([9; 32]),
        paymail_fee_sats: Some(500),
        ..Default::default()
    };
    let squatter_reg = filled_registration(
        squatter_addr,
        squatted_hash,
        [4; 32],
        Txid([4; 32]),
        squatter_data.clone(),
    );
    let squatter_outpoint = OutPoint::Regular {
        txid: Txid([5; 32]),
        vout: 0,
    };
    let squatter_output = FilledOutput::new(
        squatter_addr,
        FilledOutputContent::BitName(squatted_hash),
    );
    let fund_outpoint_1 = OutPoint::Regular {
        txid: Txid([20; 32]),
        vout: 0,
    };
    let fund_outpoint_2 = OutPoint::Regular {
        txid: Txid([21; 32]),
        vout: 0,
    };
    let fund_output = FilledOutput::new_bitcoin_value(
        funder_addr,
        bitcoin::Amount::from_sat(1_000),
    );
    let squatter_seq_id = {
        let mut rwtxn = env.write_txn()?;
        state.bitnames.put_reservation(
            &mut rwtxn,
            squatter_reg.spent_utxos[0].reservation_data().unwrap().0,
            squatter_reg.spent_utxos[0]
                .reservation_commitment()
                .unwrap(),
            BitNameReservationPosition {
                mainchain: 100,
                sidechain: 0,
                tx_index: 1,
            },
        )?;
        state.bitnames.apply_registration(
            &mut rwtxn,
            &squatter_reg,
            squatted_hash,
            &squatter_data,
            0,
            None,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&squatter_outpoint),
            &squatter_output,
        )?;
        state.bitnames.put_bitname_outpoint(
            &mut rwtxn,
            &squatter_outpoint,
            &squatter_output,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_1),
            &fund_output,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_2),
            &fund_output,
        )?;
        let seq_id = state.bitnames.get_bitname(&rwtxn, &squatted_hash)?.seq_id;
        rwtxn.commit()?;
        seq_id
    };

    // Block 1: batch ICANN claims unregistered `fresh.org` and implicitly
    // seizes immature `squatted.com` while spending a funding input.
    let batch_tx_1 = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![
            Output::new(addr_fresh, OutputContent::BitName),
            Output::new(addr_seized, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty![fresh_name.to_owned(), squatted_name.to_owned()],
    );
    let batch_tx_1_id = batch_tx_1.txid();
    let filled_batch_1 = FilledTransaction {
        transaction: batch_tx_1.clone(),
        spent_utxos: vec![fund_output.clone()],
    };
    let auth_batch_1 = authorization::authorize(
        &mut rng,
        &[(funder_addr, &funder_key)],
        batch_tx_1,
    )?;
    let body_1 = Body::new(vec![auth_batch_1], Coinbase::default());
    let merkle_1 = Body::compute_merkle_root(
        &body_1.coinbase,
        std::slice::from_ref(&filled_batch_1),
        &body_1.authorizations,
    )?;
    let header_1 = header(Some(genesis_header.hash()), merkle_1);

    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &header_1,
            105,
            &body_1,
        )?;
        rwtxn.commit()?;
    }

    let fresh_outpoint = OutPoint::Regular {
        txid: batch_tx_1_id,
        vout: 0,
    };
    let seized_outpoint = OutPoint::Regular {
        txid: batch_tx_1_id,
        vout: 1,
    };
    {
        let rotxn = env.read_txn()?;
        // Squatter UTXO was implicitly spent to STXO with InPoint::BatchIcann
        // (distinct from the funding input's InPoint::Regular { vin: 0 }).
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rotxn, &OutPointKey::from(&squatter_outpoint))?
                .is_none()
        );
        let squatter_stxo = state
            .stxos
            .try_get(&rotxn, &OutPointKey::from(&squatter_outpoint))?
            .expect("squatter UTXO should be in STXOs");
        anyhow::ensure!(
            squatter_stxo.inpoint
                == InPoint::BatchIcann {
                    txid: batch_tx_1_id
                }
        );
        let fund_stxo = state
            .stxos
            .try_get(&rotxn, &OutPointKey::from(&fund_outpoint_1))?
            .expect("funding UTXO should be in STXOs");
        anyhow::ensure!(
            fund_stxo.inpoint
                == InPoint::Regular {
                    txid: batch_tx_1_id,
                    vin: 0,
                }
        );
        // New UTXOs and outpoint indices point to the batch outputs.
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rotxn, &OutPointKey::from(&fresh_outpoint))?
                == Some(FilledOutput::new(
                    addr_fresh,
                    FilledOutputContent::BitName(fresh_hash),
                ))
        );
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rotxn, &OutPointKey::from(&seized_outpoint))?
                == Some(FilledOutput::new(
                    addr_seized,
                    FilledOutputContent::BitName(squatted_hash),
                ))
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rotxn, &fresh_hash)?
                == Some(fresh_outpoint)
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rotxn, &squatted_hash)?
                == Some(seized_outpoint)
        );
        // Seized BitName preserves seq_id, clears MutableBitNameData, and has
        // no reservation_positions (immediately mature).
        let seized_data = state.bitnames.get_bitname(&rotxn, &squatted_hash)?;
        anyhow::ensure!(seized_data.seq_id == squatter_seq_id);
        anyhow::ensure!(
            seized_data.current().mutable_data == MutableBitNameData::default()
        );
        anyhow::ensure!(
            seized_data.reservation_positions.latest().data.is_none()
        );
        // Unregistered BitName got the next seq_id and is immediately mature.
        let fresh_data = state.bitnames.get_bitname(&rotxn, &fresh_hash)?;
        anyhow::ensure!(fresh_data.seq_id == squatter_seq_id.next());
        anyhow::ensure!(
            fresh_data.reservation_positions.latest().data.is_none()
        );

        // Immediately spendable without waiting MAX_RESERVATION_AGE.
        let transfer_fresh = FilledTransaction {
            transaction: Transaction::new(
                vec![fresh_outpoint].into(),
                vec![Output::new(addr_fresh, OutputContent::BitName)].into(),
            ),
            spent_utxos: vec![FilledOutput::new(
                addr_fresh,
                FilledOutputContent::BitName(fresh_hash),
            )],
        };
        state.validate_filled_transaction(&rotxn, 106, &transfer_fresh)?;
    }

    // An older reservation cannot challenge an ICANN-claimed BitName.
    let older_challenge = filled_registration(
        squatter_addr,
        squatted_hash,
        [7; 32],
        Txid([7; 32]),
        MutableBitNameData::default(),
    );
    {
        let mut rwtxn = env.write_txn()?;
        state.bitnames.put_reservation(
            &mut rwtxn,
            older_challenge.spent_utxos[0].reservation_data().unwrap().0,
            older_challenge.spent_utxos[0]
                .reservation_commitment()
                .unwrap(),
            BitNameReservationPosition {
                mainchain: 99,
                sidechain: 0,
                tx_index: 0,
            },
        )?;
        let err = state
            .validate_bitnames(&rwtxn, 106, &older_challenge)
            .expect_err("ICANN-claimed BitName must not be challengeable");
        anyhow::ensure!(matches!(
            err,
            Error::BitNameAlreadyRegistered { name_hash } if name_hash == squatted_hash
        ));
    }

    // Block 2: re-claim `squatted.com` a second time to `addr_reclaimed`.
    let batch_tx_2 = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_2],
        vec![
            Output::new(addr_reclaimed, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty![squatted_name.to_owned()],
    );
    let batch_tx_2_id = batch_tx_2.txid();
    let filled_batch_2 = FilledTransaction {
        transaction: batch_tx_2.clone(),
        spent_utxos: vec![fund_output],
    };
    let auth_batch_2 = authorization::authorize(
        &mut rng,
        &[(funder_addr, &funder_key)],
        batch_tx_2,
    )?;
    let body_2 = Body::new(vec![auth_batch_2], Coinbase::default());
    let merkle_2 = Body::compute_merkle_root(
        &body_2.coinbase,
        std::slice::from_ref(&filled_batch_2),
        &body_2.authorizations,
    )?;
    let header_2 = header(Some(header_1.hash()), merkle_2);
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &header_2,
            110,
            &body_2,
        )?;
        rwtxn.commit()?;
    }

    let reclaimed_outpoint = OutPoint::Regular {
        txid: batch_tx_2_id,
        vout: 0,
    };
    {
        let rotxn = env.read_txn()?;
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rotxn, &OutPointKey::from(&seized_outpoint))?
                .is_none()
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rotxn, &squatted_hash)?
                == Some(reclaimed_outpoint)
        );
    }

    // Disconnect block 2: restores `seized_outpoint`.
    {
        let mut rwtxn = env.write_txn()?;
        disconnect_tip_body(&state, &mut rwtxn, &header_2, &body_2)?;
        disconnect_tip_header(&state, &mut rwtxn, &header_2)?;
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rwtxn, &OutPointKey::from(&reclaimed_outpoint))?
                .is_none()
        );
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rwtxn, &OutPointKey::from(&seized_outpoint))?
                == Some(FilledOutput::new(
                    addr_seized,
                    FilledOutputContent::BitName(squatted_hash),
                ))
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rwtxn, &squatted_hash)?
                == Some(seized_outpoint)
        );
        rwtxn.commit()?;
    }

    // Disconnect block 1: deletes `fresh.org`, restores squatter's UTXO,
    // original MutableBitNameData, and reservation_positions.
    {
        let mut rwtxn = env.write_txn()?;
        disconnect_tip_body(&state, &mut rwtxn, &header_1, &body_1)?;
        disconnect_tip_header(&state, &mut rwtxn, &header_1)?;
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname(&rwtxn, &fresh_hash)?
                .is_none()
        );
        anyhow::ensure!(
            state.bitnames.next_seq(&rwtxn)? == squatter_seq_id.next()
        );
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rwtxn, &OutPointKey::from(&squatter_outpoint))?
                == Some(squatter_output)
        );
        anyhow::ensure!(
            state
                .stxos
                .try_get(&rwtxn, &OutPointKey::from(&squatter_outpoint))?
                .is_none()
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rwtxn, &squatted_hash)?
                == Some(squatter_outpoint)
        );
        let restored = state.bitnames.get_bitname(&rwtxn, &squatted_hash)?;
        anyhow::ensure!(restored.current().mutable_data == squatter_data);
        anyhow::ensure!(
            restored.reservation_positions.latest().data
                == Some(BitNameReservationPosition {
                    mainchain: 100,
                    sidechain: 0,
                    tx_index: 1,
                })
        );
    }

    Ok(())
}

#[test]
fn batch_icann_absolute_sunset() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("batch_icann_sunset")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);
    let funder_key = SigningKey::new(&mut rng);
    let funder_addr =
        authorization::get_address(VerifyingKey::from(&funder_key));
    let addr = Address([1; 20]);
    let genesis_prev_main_height = 1_000;

    let genesis_body = Body {
        coinbase: Coinbase::default(),
        transactions: Vec::new(),
        authorizations: Vec::new(),
    };
    let genesis_merkle_root = Body::compute_merkle_root::<FilledTransaction>(
        &genesis_body.coinbase,
        &[],
        &genesis_body.authorizations,
    )?;
    let genesis_header = header(None, genesis_merkle_root);
    let fund_outpoint_1 = OutPoint::Regular {
        txid: Txid([30; 32]),
        vout: 0,
    };
    let fund_outpoint_2 = OutPoint::Regular {
        txid: Txid([31; 32]),
        vout: 0,
    };
    let fund_output = FilledOutput::new_bitcoin_value(
        funder_addr,
        bitcoin::Amount::from_sat(1_000),
    );
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &genesis_header,
            genesis_prev_main_height,
            &genesis_body,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_1),
            &fund_output,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_2),
            &fund_output,
        )?;
        rwtxn.commit()?;
    }

    // Apply a batch ICANN tx mid-way through the sunset window.
    let tx_1 = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![
            Output::new(addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["first.com".to_owned()],
    );
    let filled_1 = FilledTransaction {
        transaction: tx_1.clone(),
        spent_utxos: vec![fund_output.clone()],
    };
    let auth_1 = authorization::authorize(
        &mut rng,
        &[(funder_addr, &funder_key)],
        tx_1,
    )?;
    let body_1 = Body::new(vec![auth_1], Coinbase::default());
    let merkle_1 = Body::compute_merkle_root(
        &body_1.coinbase,
        std::slice::from_ref(&filled_1),
        &body_1.authorizations,
    )?;
    let header_1 = header(Some(genesis_header.hash()), merkle_1);
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &header_1,
            genesis_prev_main_height + 10_000,
            &body_1,
        )?;
        rwtxn.commit()?;
    }

    // Sunset is absolute from genesis_prev_main_height and does NOT reset
    // when earlier batch ICANN transactions occur.
    let tx_2 = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_2],
        vec![
            Output::new(addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["second.com".to_owned()],
    );
    let filled_2 = FilledTransaction {
        transaction: tx_2,
        spent_utxos: vec![fund_output],
    };
    let last_valid_prev_main_height =
        genesis_prev_main_height + constants::BATCH_ICANN_SUNSET_BLOCKS;
    {
        let rotxn = env.read_txn()?;
        state.validate_filled_transaction(
            &rotxn,
            last_valid_prev_main_height,
            &filled_2,
        )?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                last_valid_prev_main_height + 1,
                &filled_2,
            )
            .expect_err("batch ICANN must expire 52,560 mainchain blocks after genesis BMM");
        anyhow::ensure!(matches!(err, Error::BatchIcannSunset));
    }

    // Disconnecting back through genesis clears genesis_prev_main_height.
    {
        let mut rwtxn = env.write_txn()?;
        disconnect_tip_body(&state, &mut rwtxn, &header_1, &body_1)?;
        disconnect_tip_header(&state, &mut rwtxn, &header_1)?;
        disconnect_tip_body(
            &state,
            &mut rwtxn,
            &genesis_header,
            &genesis_body,
        )?;
        disconnect_tip_header(&state, &mut rwtxn, &genesis_header)?;
        anyhow::ensure!(
            state
                .genesis_prev_main_height
                .try_get(&rwtxn, &())?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn batch_icann_validation_rejections() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("batch_icann_rejections")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);
    let owner_key = SigningKey::new(&mut rng);
    let owner_addr = authorization::get_address(VerifyingKey::from(&owner_key));
    let other_addr = Address([9; 20]);

    let fund_outpoint_1 = OutPoint::Regular {
        txid: Txid([40; 32]),
        vout: 0,
    };
    let fund_outpoint_2 = OutPoint::Regular {
        txid: Txid([41; 32]),
        vout: 0,
    };
    let fund_output = FilledOutput::new_bitcoin_value(
        owner_addr,
        bitcoin::Amount::from_sat(1_000),
    );
    {
        let mut rwtxn = env.write_txn()?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_1),
            &fund_output,
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_outpoint_2),
            &fund_output,
        )?;
        rwtxn.commit()?;
    }

    // Zero-input batch ICANN tx rejected (replay protection requires an input).
    let no_input_tx = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        Vec::new(),
        vec![Output::new(other_addr, OutputContent::BitName)],
        nonempty!["noinput.com".to_owned()],
    );
    {
        let rotxn = env.read_txn()?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                0,
                &FilledTransaction {
                    transaction: no_input_tx,
                    spent_utxos: Vec::new(),
                },
            )
            .expect_err("zero-input batch ICANN tx must be rejected");
        anyhow::ensure!(matches!(err, Error::BatchIcannMissingInput));
    }

    // Duplicate plain_names in one tx rejected.
    let dup_tx = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![
            Output::new(other_addr, OutputContent::BitName),
            Output::new(other_addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["dup.com".to_owned(), "dup.com".to_owned()],
    );
    {
        let rotxn = env.read_txn()?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                0,
                &FilledTransaction {
                    transaction: dup_tx,
                    spent_utxos: vec![fund_output.clone()],
                },
            )
            .expect_err("duplicate names in one batch ICANN tx must fail");
        anyhow::ensure!(matches!(
            err,
            Error::AmbiguousBitNameRegistration { name_hash: h } if h == name_hash("dup.com")
        ));
    }

    // Wrong signing key rejected.
    let bad_sig_tx = sign_batch_icann(
        &mut rng,
        &owner_key,
        vec![fund_outpoint_1],
        vec![
            Output::new(other_addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["example.com".to_owned()],
    );
    {
        let rotxn = env.read_txn()?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                0,
                &FilledTransaction {
                    transaction: bad_sig_tx,
                    spent_utxos: vec![fund_output.clone()],
                },
            )
            .expect_err("invalid batch ICANN signature must be rejected");
        anyhow::ensure!(matches!(
            err,
            Error::InvalidBatchIcannRegistrationSignature
        ));
    }

    // Seed a mature BitName `owned.com` to test explicit spend + implicit
    // seizure conflicts.
    let owned_hash = name_hash("owned.com");
    let owned_outpoint = OutPoint::Regular {
        txid: Txid([11; 32]),
        vout: 0,
    };
    let owned_output =
        FilledOutput::new(owner_addr, FilledOutputContent::BitName(owned_hash));
    {
        let mut rwtxn = env.write_txn()?;
        let seed_batch = sign_batch_icann(
            &mut rng,
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            vec![fund_outpoint_1],
            vec![
                Output::new(owner_addr, OutputContent::BitName),
                Output::from(fund_output.clone()),
            ],
            nonempty!["owned.com".to_owned()],
        );
        let seed_filled = FilledTransaction {
            transaction: seed_batch,
            spent_utxos: vec![fund_output.clone()],
        };
        let Some(TxData::BatchIcann(data)) = seed_filled.data() else {
            unreachable!();
        };
        state.bitnames.apply_batch_icann(
            &mut rwtxn,
            &seed_filled,
            data,
            0,
            hashlink::LinkedHashMap::new(),
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&owned_outpoint),
            &owned_output,
        )?;
        state.bitnames.put_bitname_outpoint(
            &mut rwtxn,
            &owned_outpoint,
            &owned_output,
        )?;
        rwtxn.commit()?;
    }

    // Same tx both explicitly spending and implicitly seizing `owned.com`.
    let self_conflict_tx = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![owned_outpoint],
        vec![
            Output::new(owner_addr, OutputContent::BitName),
            Output::new(other_addr, OutputContent::BitName),
        ],
        nonempty!["owned.com".to_owned()],
    );
    {
        let rotxn = env.read_txn()?;
        let err = state
            .validate_filled_transaction(
                &rotxn,
                10,
                &FilledTransaction {
                    transaction: self_conflict_tx,
                    spent_utxos: vec![owned_output.clone()],
                },
            )
            .expect_err(
                "explicit spend + implicit seizure in one tx must fail",
            );
        anyhow::ensure!(matches!(err, Error::UtxoDoubleSpent));
    }

    // Block with one tx transferring `owned.com` and another batch ICANN tx
    // seizing `owned.com` must be rejected as a double-spend.
    let transfer_tx = Transaction::new(
        vec![owned_outpoint].into(),
        vec![Output::new(owner_addr, OutputContent::BitName)].into(),
    );
    let filled_transfer = FilledTransaction {
        transaction: transfer_tx.clone(),
        spent_utxos: vec![owned_output],
    };
    let auth_transfer = authorization::authorize(
        &mut rng,
        &[(owner_addr, &owner_key)],
        transfer_tx,
    )?;
    let seize_tx = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![
            Output::new(other_addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["owned.com".to_owned()],
    );
    let filled_seize = FilledTransaction {
        transaction: seize_tx.clone(),
        spent_utxos: vec![fund_output.clone()],
    };
    let auth_seize = authorization::authorize(
        &mut rng,
        &[(owner_addr, &owner_key)],
        seize_tx,
    )?;
    let conflict_body =
        Body::new(vec![auth_transfer, auth_seize], Coinbase::default());
    let conflict_merkle = Body::compute_merkle_root(
        &conflict_body.coinbase,
        &[filled_transfer, filled_seize],
        &conflict_body.authorizations,
    )?;
    let conflict_header = header(None, conflict_merkle);
    {
        let rotxn = env.read_txn()?;
        let err = validate(
            &batch_verification_ctxt,
            &state,
            &rotxn,
            &conflict_header,
            10,
            &conflict_body,
        )
        .expect_err(
            "explicit spend + implicit seizure in same block must fail",
        );
        anyhow::ensure!(matches!(err, Error::UtxoDoubleSpent));
    }

    // Two batch ICANN txs claiming the same name in one block must be rejected.
    let claim_a = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![
            Output::new(owner_addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["race.com".to_owned()],
    );
    let claim_b = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_2],
        vec![
            Output::new(other_addr, OutputContent::BitName),
            Output::from(fund_output.clone()),
        ],
        nonempty!["race.com".to_owned()],
    );
    let auth_claim_a = authorization::authorize(
        &mut rng,
        &[(owner_addr, &owner_key)],
        claim_a.clone(),
    )?;
    let auth_claim_b = authorization::authorize(
        &mut rng,
        &[(owner_addr, &owner_key)],
        claim_b.clone(),
    )?;
    let race_body =
        Body::new(vec![auth_claim_a, auth_claim_b], Coinbase::default());
    let race_merkle = Body::compute_merkle_root(
        &race_body.coinbase,
        &[
            FilledTransaction {
                transaction: claim_a,
                spent_utxos: vec![fund_output.clone()],
            },
            FilledTransaction {
                transaction: claim_b,
                spent_utxos: vec![fund_output],
            },
        ],
        &race_body.authorizations,
    )?;
    let race_header = header(None, race_merkle);
    {
        let rotxn = env.read_txn()?;
        let err = validate(
            &batch_verification_ctxt,
            &state,
            &rotxn,
            &race_header,
            10,
            &race_body,
        )
        .expect_err("two batch ICANN txs for same name in one block must fail");
        anyhow::ensure!(matches!(
            err,
            Error::AmbiguousBitNameRegistration { name_hash: h } if h == name_hash("race.com")
        ));
    }

    Ok(())
}
