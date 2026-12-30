//! Builds the starting files in `res/names` from
//! `res/preregistered_names.csv`, and prints the hashes that belong in
//! `types/name/start.rs`.
//!
//! Names with existing keys can be listed in `res/names/existing_keys.csv`,
//! with a name and an owner key on each line.

#![allow(clippy::print_stdout)]

use std::path::Path;

use anyhow::Context as _;
use plain_bitnames_types::{
    PublicKey,
    name::{
        NameRow,
        start::{N_ADMIN_KEYS, build, regtest_admin_keys},
    },
};

/// First column of a CSV file with a header. Names can't need quoting.
fn first_column(csv: &str) -> impl Iterator<Item = String> + '_ {
    csv.lines()
        .skip(1)
        .filter_map(|line| line.split(',').next())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn main() -> anyhow::Result<()> {
    let res = Path::new(env!("CARGO_MANIFEST_DIR")).join("../res");
    let csv = std::fs::read_to_string(res.join("preregistered_names.csv"))?;
    let pre_registered: Vec<String> = first_column(&csv).collect();
    let existing_path = res.join("names/existing_keys.csv");
    let existing = if existing_path.exists() {
        std::fs::read_to_string(existing_path)?
            .lines()
            .map(|line| {
                let (name, key) =
                    line.split_once(',').context("expected `name,key`")?;
                let key: PublicKey = key.trim().parse()?;
                Ok((name.trim().to_owned(), key))
            })
            .collect::<anyhow::Result<_>>()?
    } else {
        Vec::new()
    };
    for (file, constant, keys) in [
        (
            "placeholder_rows.bin",
            "PLACEHOLDER_ROWS_HASH",
            [NameRow::NO_KEY; N_ADMIN_KEYS],
        ),
        (
            "regtest_rows.bin",
            "REGTEST_ROWS_HASH",
            regtest_admin_keys(),
        ),
    ] {
        let (rows, names) = build(&keys, &existing, &pre_registered)?;
        std::fs::write(res.join("names").join(file), &rows)?;
        std::fs::write(res.join("names/plain_names.txt"), names)?;
        println!("{constant}: {}", blake3::hash(&rows));
    }
    Ok(())
}
