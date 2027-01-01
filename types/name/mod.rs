//! BitNames: rows, payloads, operations and states

mod onion;
mod op;
mod payload;
mod plain;
mod reference;
mod row;
mod side;
pub mod start;

pub use onion::onion_address;
pub use op::{
    FriendChange, NameOp, OpSigner, PendingKind, RevealedName,
    destinations_hash,
};
pub use payload::{
    BODY_SIZE, FIRST_PAYLOAD_SIZE, FirstPayload, PayloadError, PayloadFields,
    SECOND_BODY_SIZE, SECOND_PAYLOAD_SIZE, SecondPayload,
};
pub use plain::{
    PlainName, PlainNameError, canonical_name, check_plain_name, is_icann_name,
    name_hash, parse_plain_name,
};
pub use reference::{
    Destination, FriendRef, NameRef, OwnerRef, ParseNameRefError,
};
pub use row::{
    Error as RowError, Friend, GroupKind, N_SLOTS, NameRow, NameRowInfo,
    NameSetup, Owner, ROW_SIZE, Slot, Status, StoredState, UnitsNeeded,
    check_units,
};
pub use side::{
    Change, Contest, Contribution, FriendMessage, Mark, NameInfo, NameSide,
    NameState, PendingChange, RecentChange, RecentChangeKind, Recovery,
    RecoveryWithdrawal, UnitChange, WaitingWithdrawal, name_states,
};
