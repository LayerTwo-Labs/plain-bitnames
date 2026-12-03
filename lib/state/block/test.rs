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

    let (genesis_header, genesis_body) = build_block(None, Vec::new())?;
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
    let (update_header, update_body) = build_block(
        Some(genesis_header.hash()),
        vec![(authorized_update, filled_update_tx)],
    )?;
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
    let transferred_outpoint = OutPoint::Regular {
        txid: filled_transfer.txid(),
        vout: 0,
    };
    let (transfer_header, transfer_body) =
        build_block(None, vec![(authorized_transfer, filled_transfer)])?;
    let (prune_header, prune_body) =
        build_block(Some(transfer_header.hash()), Vec::new())?;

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
    let (header, body) =
        build_block(Some([5; 32].into()), vec![(authorized, older.clone())])?;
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

fn build_block(
    prev_side_hash: Option<BlockHash>,
    txs: Vec<(crate::types::AuthorizedTransaction, FilledTransaction)>,
) -> anyhow::Result<(Header, Body)> {
    let (auth_txs, filled_txs): (Vec<_>, Vec<_>) = txs.into_iter().unzip();
    let body = Body::new(auth_txs, Coinbase::default());
    let merkle_root = Body::compute_merkle_root(
        &body.coinbase,
        &filled_txs,
        &body.authorizations,
    )?;
    Ok((header(prev_side_hash, merkle_root), body))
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

fn funded_batch_icann(
    rng: &mut impl authorization::rand_core::CryptoRng,
    icann_key: &SigningKey,
    funder_key: &SigningKey,
    fund_outpoint: OutPoint,
    fund_output: FilledOutput,
    dests: NonEmpty<(Address, &str)>,
) -> anyhow::Result<(crate::types::AuthorizedTransaction, FilledTransaction)> {
    let funder_addr = fund_output.address;
    let mut outputs = Vec::with_capacity(dests.len() + 1);
    let plain_names = dests.map(|(addr, name)| {
        outputs.push(Output::new(addr, OutputContent::BitName));
        name.to_owned()
    });
    outputs.push(Output::from(fund_output.clone()));
    let tx = sign_batch_icann(
        rng,
        icann_key,
        vec![fund_outpoint],
        outputs,
        plain_names,
    );
    let filled = FilledTransaction {
        transaction: tx.clone(),
        spent_utxos: vec![fund_output],
    };
    let auth = authorization::authorize(rng, &[(funder_addr, funder_key)], tx)?;
    Ok((auth, filled))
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
    let (addr_fresh, addr_seized, addr_reclaimed) =
        (Address([1; 20]), Address([2; 20]), Address([3; 20]));

    let (squatted_name, fresh_name) = ("squatted.com", "fresh.org");
    let (squatted_hash, fresh_hash) =
        (name_hash(squatted_name), name_hash(fresh_name));

    let (genesis_header, genesis_body) = build_block(None, Vec::new())?;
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
    let fund_op_1 = OutPoint::Regular {
        txid: Txid([20; 32]),
        vout: 0,
    };
    let fund_op_2 = OutPoint::Regular {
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
        for (op, out) in [
            (squatter_outpoint, &squatter_output),
            (fund_op_1, &fund_output),
            (fund_op_2, &fund_output),
        ] {
            state.utxos.put(&mut rwtxn, &OutPointKey::from(&op), out)?;
        }
        state.bitnames.put_bitname_outpoint(
            &mut rwtxn,
            &squatter_outpoint,
            &squatter_output,
        )?;
        let seq_id = state.bitnames.get_bitname(&rwtxn, &squatted_hash)?.seq_id;
        rwtxn.commit()?;
        seq_id
    };

    // Block 1: claim unregistered `fresh.org` and implicitly seize immature
    // `squatted.com`.
    let (auth_batch_1, filled_batch_1) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &funder_key,
        fund_op_1,
        fund_output.clone(),
        nonempty![(addr_fresh, fresh_name), (addr_seized, squatted_name)],
    )?;
    let batch_tx_1_id = filled_batch_1.txid();
    let (header_1, body_1) = build_block(
        Some(genesis_header.hash()),
        vec![(auth_batch_1, filled_batch_1)],
    )?;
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
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rotxn, &OutPointKey::from(&squatter_outpoint))?
                .is_none()
        );
        anyhow::ensure!(
            state
                .stxos
                .try_get(&rotxn, &OutPointKey::from(&squatter_outpoint))?
                .map(|s| s.inpoint)
                == Some(InPoint::BatchIcann {
                    txid: batch_tx_1_id
                })
        );
        anyhow::ensure!(
            state
                .stxos
                .try_get(&rotxn, &OutPointKey::from(&fund_op_1))?
                .map(|s| s.inpoint)
                == Some(InPoint::Regular {
                    txid: batch_tx_1_id,
                    vin: 0,
                })
        );
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rotxn, &fresh_hash)?
                == Some(fresh_outpoint)
                && state
                    .bitnames
                    .try_get_bitname_outpoint(&rotxn, &squatted_hash)?
                    == Some(seized_outpoint)
        );
        let seized_data = state.bitnames.get_bitname(&rotxn, &squatted_hash)?;
        anyhow::ensure!(seized_data.seq_id == squatter_seq_id);
        anyhow::ensure!(
            seized_data.current().mutable_data == MutableBitNameData::default()
                && seized_data.reservation_positions.latest().data.is_none()
        );
        let fresh_data = state.bitnames.get_bitname(&rotxn, &fresh_hash)?;
        anyhow::ensure!(
            fresh_data.seq_id == squatter_seq_id.next()
                && fresh_data.reservation_positions.latest().data.is_none()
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

    // Block 2: re-claim `squatted.com` a second time.
    let (auth_batch_2, filled_batch_2) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &funder_key,
        fund_op_2,
        fund_output,
        NonEmpty::new((addr_reclaimed, squatted_name)),
    )?;
    let reclaimed_outpoint = OutPoint::Regular {
        txid: filled_batch_2.txid(),
        vout: 0,
    };
    let (header_2, body_2) = build_block(
        Some(header_1.hash()),
        vec![(auth_batch_2, filled_batch_2)],
    )?;
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &header_2,
            110,
            &body_2,
        )?;
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rwtxn, &squatted_hash)?
                == Some(reclaimed_outpoint)
        );
        // Disconnect block 2 then block 1 and verify full rollback.
        disconnect_tip_body(&state, &mut rwtxn, &header_2, &body_2)?;
        disconnect_tip_header(&state, &mut rwtxn, &header_2)?;
        anyhow::ensure!(
            state
                .bitnames
                .try_get_bitname_outpoint(&rwtxn, &squatted_hash)?
                == Some(seized_outpoint)
        );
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
                && state
                    .stxos
                    .try_get(&rwtxn, &OutPointKey::from(&squatter_outpoint))?
                    .is_none()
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

    let (genesis_header, genesis_body) = build_block(None, Vec::new())?;
    let fund_op_1 = OutPoint::Regular {
        txid: Txid([30; 32]),
        vout: 0,
    };
    let fund_op_2 = OutPoint::Regular {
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
        for op in [fund_op_1, fund_op_2] {
            state.utxos.put(
                &mut rwtxn,
                &OutPointKey::from(&op),
                &fund_output,
            )?;
        }
        rwtxn.commit()?;
    }

    // Mid-window batch ICANN tx must not reset the absolute sunset.
    let (auth_1, filled_1) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &funder_key,
        fund_op_1,
        fund_output.clone(),
        NonEmpty::new((addr, "first.com")),
    )?;
    let (header_1, body_1) =
        build_block(Some(genesis_header.hash()), vec![(auth_1, filled_1)])?;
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

    let (_, filled_2) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &funder_key,
        fund_op_2,
        fund_output,
        NonEmpty::new((addr, "second.com")),
    )?;
    let last_valid =
        genesis_prev_main_height + constants::BATCH_ICANN_SUNSET_BLOCKS;
    {
        let rotxn = env.read_txn()?;
        state.validate_filled_transaction(&rotxn, last_valid, &filled_2)?;
        let err = state
            .validate_filled_transaction(&rotxn, last_valid + 1, &filled_2)
            .expect_err(
                "batch ICANN must expire after 52,560 mainchain blocks",
            );
        anyhow::ensure!(matches!(err, Error::BatchIcannSunset));
    }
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

    let fund_op = OutPoint::Regular {
        txid: Txid([40; 32]),
        vout: 0,
    };
    let fund_output = FilledOutput::new_bitcoin_value(
        owner_addr,
        bitcoin::Amount::from_sat(1_000),
    );
    let owned_hash = name_hash("owned.com");
    let owned_outpoint = OutPoint::Regular {
        txid: Txid([11; 32]),
        vout: 0,
    };
    let owned_output =
        FilledOutput::new(owner_addr, FilledOutputContent::BitName(owned_hash));
    {
        let mut rwtxn = env.write_txn()?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&fund_op),
            &fund_output,
        )?;
        let (_, seed_filled) = funded_batch_icann(
            &mut rng,
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            &owner_key,
            fund_op,
            fund_output.clone(),
            NonEmpty::new((owner_addr, "owned.com")),
        )?;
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

    let rotxn = env.read_txn()?;
    // 1. Zero-input batch ICANN tx rejected.
    let no_input_tx = sign_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        Vec::new(),
        vec![Output::new(other_addr, OutputContent::BitName)],
        nonempty!["noinput.com".to_owned()],
    );
    anyhow::ensure!(matches!(
        state.validate_filled_transaction(
            &rotxn,
            0,
            &FilledTransaction {
                transaction: no_input_tx,
                spent_utxos: Vec::new(),
            },
        ),
        Err(Error::BatchIcannMissingInput)
    ));

    // 2. Duplicate plain_names in one tx rejected.
    let (_, dup_filled) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &owner_key,
        fund_op,
        fund_output.clone(),
        nonempty![(other_addr, "dup.com"), (other_addr, "dup.com")],
    )?;
    anyhow::ensure!(matches!(
        state.validate_filled_transaction(&rotxn, 0, &dup_filled),
        Err(Error::DuplicateBatchIcannName { plain_name }) if plain_name == "dup.com"
    ));

    // 3. Wrong signing key rejected.
    let (_, bad_sig_filled) = funded_batch_icann(
        &mut rng,
        &owner_key,
        &owner_key,
        fund_op,
        fund_output.clone(),
        NonEmpty::new((other_addr, "example.com")),
    )?;
    anyhow::ensure!(matches!(
        state.validate_filled_transaction(&rotxn, 0, &bad_sig_filled),
        Err(Error::InvalidBatchIcannRegistrationSignature)
    ));

    // 4. Same tx both explicitly spending and implicitly seizing `owned.com`.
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
    anyhow::ensure!(matches!(
        state.validate_filled_transaction(
            &rotxn,
            10,
            &FilledTransaction {
                transaction: self_conflict_tx,
                spent_utxos: vec![owned_output.clone()],
            },
        ),
        Err(Error::UtxoDoubleSpent)
    ));

    // 5. Batch ICANN seizing pre-block `owned_outpoint` followed by an
    //    explicit spend of `owned_outpoint` in the same block -> double-spend.
    let (auth_seize, filled_seize) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &owner_key,
        fund_op,
        fund_output,
        NonEmpty::new((other_addr, "owned.com")),
    )?;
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
    let (conflict_header, conflict_body) = build_block(
        None,
        vec![(auth_seize, filled_seize), (auth_transfer, filled_transfer)],
    )?;
    anyhow::ensure!(matches!(
        validate(
            &batch_verification_ctxt,
            &state,
            &rotxn,
            &conflict_header,
            10,
            &conflict_body,
        ),
        Err(Error::UtxoDoubleSpent)
    ));
    Ok(())
}

#[test]
fn same_block_multiple_registrations() -> anyhow::Result<()> {
    let (_temp_dir, env, state) =
        fresh_state("same_block_multiple_registrations")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);
    let key = SigningKey::new(&mut rng);
    let addr = authorization::get_address(VerifyingKey::from(&key));
    let (addr_b, addr_c, addr_d) =
        (Address([2; 20]), Address([3; 20]), Address([4; 20]));

    let (x_name, y_name) = ("multi.com", "transfer.org");
    let (x_hash, y_hash) = (name_hash(x_name), name_hash(y_name));

    let older_reg = filled_registration(
        addr,
        x_hash,
        [1; 32],
        Txid([1; 32]),
        MutableBitNameData {
            commitment: Some([0xAA; 32]),
            ..Default::default()
        },
    );
    let newer_reg = filled_registration(
        addr,
        x_hash,
        [2; 32],
        Txid([2; 32]),
        MutableBitNameData {
            commitment: Some([0xBB; 32]),
            ..Default::default()
        },
    );
    let fund_ops: [OutPoint; 3] = [50u8, 51, 52].map(|i| OutPoint::Regular {
        txid: Txid([i; 32]),
        vout: 0,
    });
    let fund_out =
        FilledOutput::new_bitcoin_value(addr, bitcoin::Amount::from_sat(1_000));
    let y_pre_op = OutPoint::Regular {
        txid: Txid([60; 32]),
        vout: 0,
    };
    let y_pre_out =
        FilledOutput::new(addr, FilledOutputContent::BitName(y_hash));

    // Seed genesis block (height 0), reservations, funding UTXOs, and pre-block
    // mature BitName `transfer.org`.
    let (genesis_header, genesis_body) = build_block(None, Vec::new())?;
    {
        let mut rwtxn = env.write_txn()?;
        state.apply_block(
            &mut rwtxn,
            &batch_verification_ctxt,
            &genesis_header,
            100,
            &genesis_body,
        )?;
        for (reg, tx_index) in [(&older_reg, 0u32), (&newer_reg, 1)] {
            let res_op = reg.transaction.inputs.0[0];
            let res_out = &reg.spent_utxos[0];
            let (res_txid, commitment) = res_out.reservation_data().unwrap();
            state.bitnames.put_reservation(
                &mut rwtxn,
                res_txid,
                commitment,
                BitNameReservationPosition {
                    mainchain: 100,
                    sidechain: 0,
                    tx_index,
                },
            )?;
            state.utxos.put(
                &mut rwtxn,
                &OutPointKey::from(&res_op),
                res_out,
            )?;
            state.bitnames.put_reservation_outpoint_at_initial_height(
                &mut rwtxn, &res_op, res_out,
            )?;
        }
        for op in fund_ops {
            state
                .utxos
                .put(&mut rwtxn, &OutPointKey::from(&op), &fund_out)?;
        }
        let (_, seed_y) = funded_batch_icann(
            &mut rng,
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            &key,
            fund_ops[0],
            fund_out.clone(),
            NonEmpty::new((addr, y_name)),
        )?;
        let Some(TxData::BatchIcann(seed_y_data)) = seed_y.data() else {
            unreachable!();
        };
        state.bitnames.apply_batch_icann(
            &mut rwtxn,
            &seed_y,
            seed_y_data,
            0,
            hashlink::LinkedHashMap::new(),
        )?;
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&y_pre_op),
            &y_pre_out,
        )?;
        state
            .bitnames
            .put_bitname_outpoint(&mut rwtxn, &y_pre_op, &y_pre_out)?;
        rwtxn.commit()?;
    }

    let auth_older = authorization::authorize(
        &mut rng,
        &[(addr, &key)],
        older_reg.transaction.clone(),
    )?;
    let auth_newer = authorization::authorize(
        &mut rng,
        &[(addr, &key)],
        newer_reg.transaction.clone(),
    )?;
    let (auth_icann_1, filled_icann_1) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &key,
        fund_ops[0],
        fund_out.clone(),
        NonEmpty::new((addr_b, x_name)),
    )?;
    let (auth_icann_2, filled_icann_2) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &key,
        fund_ops[1],
        fund_out.clone(),
        NonEmpty::new((addr_c, x_name)),
    )?;
    let y_transfer_tx = Transaction::new(
        vec![y_pre_op].into(),
        vec![Output::new(addr_b, OutputContent::BitName)].into(),
    );
    let y_transfer_filled = FilledTransaction {
        transaction: y_transfer_tx.clone(),
        spent_utxos: vec![y_pre_out.clone()],
    };
    let y_transfer_auth =
        authorization::authorize(&mut rng, &[(addr, &key)], y_transfer_tx)?;
    let (auth_icann_y, filled_icann_y) = funded_batch_icann(
        &mut rng,
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        &key,
        fund_ops[2],
        fund_out,
        NonEmpty::new((addr_d, y_name)),
    )?;

    // Invalid same-block orders:
    // (a) older reg followed by newer reg -> BitNameReservationNotOlder
    let (bad_hdr_a, bad_body_a) = build_block(
        Some(genesis_header.hash()),
        vec![
            (auth_older.clone(), older_reg.clone()),
            (auth_newer.clone(), newer_reg.clone()),
        ],
    )?;
    // (b) BatchIcann followed by BitNameRegistration -> BitNameAlreadyRegistered
    let (bad_hdr_b, bad_body_b) = build_block(
        Some(genesis_header.hash()),
        vec![
            (auth_icann_1.clone(), filled_icann_1.clone()),
            (auth_older.clone(), older_reg.clone()),
        ],
    )?;
    {
        let rotxn = env.read_txn()?;
        anyhow::ensure!(matches!(
            validate(
                &batch_verification_ctxt,
                &state,
                &rotxn,
                &bad_hdr_a,
                105,
                &bad_body_a,
            ),
            Err(Error::BitNameReservationNotOlder { name_hash: h }) if h == x_hash
        ));
        anyhow::ensure!(matches!(
            validate(
                &batch_verification_ctxt,
                &state,
                &rotxn,
                &bad_hdr_b,
                105,
                &bad_body_b,
            ),
            Err(Error::BitNameAlreadyRegistered { name_hash: h }) if h == x_hash
        ));
    }

    // Valid same-block chain:
    // newer_reg(X) -> older_reg(X) -> icann_1(X) -> icann_2(X), plus
    // transfer(Y) -> icann_y(Y).
    let o1 = OutPoint::Regular {
        txid: newer_reg.txid(),
        vout: 0,
    };
    let o2 = OutPoint::Regular {
        txid: older_reg.txid(),
        vout: 0,
    };
    let o3 = OutPoint::Regular {
        txid: filled_icann_1.txid(),
        vout: 0,
    };
    let o4 = OutPoint::Regular {
        txid: filled_icann_2.txid(),
        vout: 0,
    };
    let y1 = OutPoint::Regular {
        txid: y_transfer_filled.txid(),
        vout: 0,
    };
    let y2 = OutPoint::Regular {
        txid: filled_icann_y.txid(),
        vout: 0,
    };
    let (hdr, body) = build_block(
        Some(genesis_header.hash()),
        vec![
            (auth_newer, newer_reg),
            (auth_older, older_reg),
            (auth_icann_1, filled_icann_1),
            (auth_icann_2, filled_icann_2),
            (y_transfer_auth, y_transfer_filled),
            (auth_icann_y, filled_icann_y),
        ],
    )?;

    let mut rwtxn = env.write_txn()?;
    state.apply_block(
        &mut rwtxn,
        &batch_verification_ctxt,
        &hdr,
        105,
        &body,
    )?;
    for spent in [o1, o2, o3, y_pre_op, y1] {
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rwtxn, &OutPointKey::from(&spent))?
                .is_none()
                && state
                    .stxos
                    .try_get(&rwtxn, &OutPointKey::from(&spent))?
                    .is_some()
        );
    }
    anyhow::ensure!(
        state.bitnames.try_get_bitname_outpoint(&rwtxn, &x_hash)? == Some(o4)
            && state.bitnames.try_get_bitname_outpoint(&rwtxn, &y_hash)?
                == Some(y2)
    );
    anyhow::ensure!(
        state
            .bitnames
            .get_bitname(&rwtxn, &x_hash)?
            .current()
            .mutable_data
            == MutableBitNameData::default()
    );

    // Full rollback restores pre-block state cleanly.
    disconnect_tip_body(&state, &mut rwtxn, &hdr, &body)?;
    disconnect_tip_header(&state, &mut rwtxn, &hdr)?;
    anyhow::ensure!(state.bitnames.try_get_bitname(&rwtxn, &x_hash)?.is_none());
    anyhow::ensure!(
        state.bitnames.try_get_bitname_outpoint(&rwtxn, &y_hash)?
            == Some(y_pre_op)
            && state.utxos.try_get(&rwtxn, &OutPointKey::from(&y_pre_op))?
                == Some(y_pre_out)
    );
    for removed in [o1, o2, o3, o4, y1, y2] {
        anyhow::ensure!(
            state
                .utxos
                .try_get(&rwtxn, &OutPointKey::from(&removed))?
                .is_none()
                && state
                    .stxos
                    .try_get(&rwtxn, &OutPointKey::from(&removed))?
                    .is_none()
        );
    }
    Ok(())
}
