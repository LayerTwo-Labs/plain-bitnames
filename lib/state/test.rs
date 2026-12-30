use crate::{
    state::{Error, State},
    types::{
        Address, AuthorizedTransaction, FilledOutput, InPoint, OutPoint,
        OutPointKey, SpentOutput, Transaction,
        authorization::{
            self, BatchVerificationContext, SigningKey, VerifyingKey,
        },
    },
};

fn temp_dir(test_name: &str) -> anyhow::Result<temp_dir::TempDir> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let res = temp_dir::TempDir::with_prefix(format!(
        "bitnames-{test_name}-{}-{nanos}",
        std::process::id()
    ))?;
    Ok(res)
}

// open a fresh state-backed env in a unique temp dir
pub fn temp_env(
    test_name: &str,
) -> anyhow::Result<(temp_dir::TempDir, sneed::Env)> {
    let temp_dir = temp_dir(test_name)?;
    let mut opts = heed::EnvOpenOptions::new();
    opts.map_size(64 * 1024 * 1024).max_dbs(State::NUM_DBS);
    let env = unsafe { sneed::Env::open(&opts, temp_dir.path()) }?;
    Ok((temp_dir, env))
}

pub fn fresh_state(
    test_name: &str,
) -> anyhow::Result<(temp_dir::TempDir, sneed::Env, State)> {
    let (temp_dir, env) = temp_env(test_name)?;
    let state = State::new(&env, crate::types::Network::Regtest)?;
    Ok((temp_dir, env, state))
}

/// Create a bitcoin filled output
pub fn bitcoin_filled_output(address: Address, sats: u64) -> FilledOutput {
    FilledOutput::new_bitcoin_value(address, bitcoin::Amount::from_sat(sats))
}

/// Fund `address` with a single bitcoin UTXO of `value` sats, returning its
/// outpoint.
fn fund(
    env: &sneed::Env,
    state: &State,
    address: Address,
    value_sats: u64,
) -> OutPoint {
    let outpoint = OutPoint::Regular {
        txid: Default::default(),
        vout: 0,
    };
    let output = bitcoin_filled_output(address, value_sats);
    let mut rwtxn = env.write_txn().unwrap();
    state
        .utxos
        .put(&mut rwtxn, &OutPointKey::from(&outpoint), &output)
        .unwrap();
    rwtxn.commit().unwrap();
    outpoint
}

/// A transaction that spends an input without supplying an authorization
/// for it must be rejected. Otherwise the `zip` of authorizations and
/// spent UTXOs silently skips the unauthorized input, allowing any UTXO to
/// be spent without a signature.
#[test]
fn validate_transaction_rejects_missing_authorization() -> anyhow::Result<()> {
    let (_temp_dir, env, state) = fresh_state("auth_count")?;
    let mut rng = rand::rng();
    let batch_verification_ctxt = BatchVerificationContext::new(&mut rng);

    let signing_key = SigningKey::new(&mut rng);
    let verifying_key = VerifyingKey::from(&signing_key);
    let address = authorization::get_address(verifying_key);
    let outpoint = fund(&env, &state, address, 1000);

    let transaction = Transaction::new(
        vec![outpoint].into(),
        vec![bitcoin_filled_output(address, 900).into()].into(),
    );

    // The attack: spend the input while providing no authorization for it.
    let unauthorized = AuthorizedTransaction {
        transaction: transaction.clone(),
        authorizations: Vec::new(),
        name_signatures: Vec::new(),
    };
    let rotxn = env.read_txn()?;
    let err = state
        .validate_transaction(
            &rotxn,
            &batch_verification_ctxt,
            0,
            &unauthorized,
        )
        .expect_err("tx with no authorizations must be rejected");
    anyhow::ensure!(
        matches!(
            err,
            Error::WrongNumberOfAuthorizations {
                expected: 1,
                received: 0
            }
        ),
        "unexpected error: {err:?}"
    );

    // The same transaction with a valid authorization is accepted.
    let authorized =
        authorization::authorize(rng, &[(address, &signing_key)], transaction)?;
    state
        .validate_transaction(&rotxn, &batch_verification_ctxt, 0, &authorized)
        .expect("correctly authorized tx should validate");
    Ok(())
}

#[test]
fn sidechain_wealth() -> anyhow::Result<()> {
    use std::str::FromStr;

    use bitcoin::hashes::Hash as _;

    let (_temp_dir, env, state) = fresh_state("sidechain-wealth")?;
    {
        let mut rwtxn = env.write_txn()?;

        // One unspent DEPOSIT UTXO: 50 sats.
        let deposit_utxo_op = OutPoint::Deposit(bitcoin::OutPoint {
            txid: bitcoin::Txid::from_str(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )?,
            vout: 0,
        });
        state.utxos.put(
            &mut rwtxn,
            &OutPointKey::from(&deposit_utxo_op),
            &bitcoin_filled_output(Address::ALL_ZEROS, 50),
        )?;

        // Two spent DEPOSIT STXOs: 100 + 100 sats.
        for (i, sats) in [(2u8, 100u64), (3u8, 100u64)] {
            let op = OutPoint::Deposit(bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array([i; 32]),
                vout: 0,
            });
            let stxo = SpentOutput {
                output: bitcoin_filled_output(Address::ALL_ZEROS, sats),
                inpoint: InPoint::Regular {
                    txid: [i; 32].into(),
                    vin: 0,
                },
            };
            state
                .stxos
                .put(&mut rwtxn, &OutPointKey::from(&op), &stxo)?;
        }

        // Two WITHDRAWAL STXOs: 10 + 10 sats
        for (i, sats) in [(4u8, 10u64), (5u8, 10u64)] {
            let op = OutPoint::Regular {
                txid: [i; 32].into(),
                vout: 0,
            };
            let stxo = SpentOutput {
                output: bitcoin_filled_output(Address::ALL_ZEROS, sats),
                inpoint: InPoint::Withdrawal {
                    m6id: crate::types::M6id(bitcoin::Txid::from_byte_array(
                        [i; 32],
                    )),
                },
            };
            state
                .stxos
                .put(&mut rwtxn, &OutPointKey::from(&op), &stxo)?;
        }

        rwtxn.commit()?;
    }

    let rotxn = env.read_txn()?;
    let sidechain_wealth = state.sidechain_wealth(&rotxn)?;

    // Correct value: deposit UTXO 50 + deposit STXOs 200 - withdrawal
    // STXOs 20 = 230 sats.
    let expected_sidechain_wealth = bitcoin::Amount::from_sat(230);
    anyhow::ensure!(
        sidechain_wealth == expected_sidechain_wealth,
        "Expected sidechain wealth ({}), but computed ({})",
        expected_sidechain_wealth,
        sidechain_wealth,
    );
    Ok(())
}
