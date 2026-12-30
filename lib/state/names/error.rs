use thiserror::Error;

use crate::types::{
    BitName, BitNameSeqId, OutPoint, Txid,
    name::{GroupKind, PendingKind, PlainNameError, RowError, start},
};

/// Why a transaction or block breaks the rules for BitNames
#[derive(Debug, Error)]
pub enum NameError {
    #[error("the BitName database is corrupt: {0}")]
    CorruptDb(String),
    #[error(transparent)]
    StartingNames(#[from] start::WrongHash),
    #[error(
        "can't disconnect the block at height {height}, because its undo data \
         was pruned"
    )]
    UndoDataPruned { height: u32 },
    #[error(transparent)]
    Row(#[from] RowError),

    // Signatures
    #[error("{0} is listed twice in the approvals")]
    DuplicateApproval(BitNameSeqId),
    #[error("{id} is a {kind} group, but only {approved} members approved")]
    GroupNotApproved {
        id: BitNameSeqId,
        kind: GroupKind,
        approved: usize,
    },
    #[error("nobody can sign for {0}")]
    NobodyCanSign(BitNameSeqId),
    #[error("expected {expected} BitName signatures, but received {received}")]
    WrongNumberOfSignatures { expected: usize, received: usize },
    #[error("too many signatures and listed names in a transaction")]
    TooManySignaturesInTx,
    #[error("too many signatures in a block")]
    TooManySignaturesInBlock,
    #[error("{0} must sign")]
    MustSign(BitNameSeqId),
    #[error(
        "{0} can't sign for others while it is new, Compromised, Disputed or \
         held"
    )]
    CantSignForOthers(BitNameSeqId),
    #[error("the vault must sign, and {0} has none")]
    NoVault(BitNameSeqId),
    #[error(
        "the deepest vault of {0} must sign, and no vault on the way can have \
         changed its own vault or members in the last 30 days"
    )]
    DeepestVaultMustSign(BitNameSeqId),
    #[error("an operation on a BitName must spend at least one coin")]
    NoInputs,

    // Which names can be used
    #[error("BitName {0} doesn't exist")]
    Missing(BitNameSeqId),
    #[error(
        "{0} is frozen until older reservations can no longer claim the name"
    )]
    Frozen(BitNameSeqId),
    #[error("{0} is Pre-Registered")]
    PreRegistered(BitNameSeqId),
    #[error("{0} isn't Pre-Registered")]
    NotPreRegistered(BitNameSeqId),
    #[error("{0} is a previous name")]
    Previous(BitNameSeqId),
    #[error("Admin names can't be unlocked or sold")]
    AdminName,
    #[error("{0} must be Unlocked")]
    NotUnlocked(BitNameSeqId),
    #[error("{0} must not be Unlocked")]
    Unlocked(BitNameSeqId),
    #[error(
        "the live key can't do this alone while {0} is Compromised or Disputed"
    )]
    CompromisedOrDisputed(BitNameSeqId),

    // Registration
    #[error("the name with hash {0} is already registered")]
    AlreadyRegistered(BitName),
    #[error(
        "the name with hash {0} was claimed with a reservation that isn't newer"
    )]
    ReservationNotOlder(BitName),
    #[error("no spent reservation matches the name with hash {0}")]
    NoReservation(BitName),
    #[error("missing BitName reservation {0}")]
    MissingReservation(Txid),
    #[error("`{name}` can't be assigned")]
    PlainName {
        name: String,
        source: PlainNameError,
    },
    #[error("`{0}` isn't an ICANN name")]
    NotIcannName(String),

    // Changes
    #[error("this wouldn't change anything")]
    NoChange,
    #[error("a pending change of the same kind has to be cancelled first")]
    AlreadyPending(PendingKind),
    #[error("no such change is pending")]
    NotPending(PendingKind),
    #[error("{0} already has friends")]
    AlreadyHasFriends(BitNameSeqId),
    #[error("no friends were listed")]
    NoFriends,
    #[error(
        "friends can only change by {allowed} units per week, and this makes \
         {total}"
    )]
    TooManyUnits { allowed: u32, total: u32 },
    #[error("a name can only change once every 6 months")]
    NameChangedRecently,

    // Marks and recoveries
    #[error("{0} is neither the vault nor a friend with units")]
    NotListed(BitNameSeqId),
    #[error("{0} already marked this name")]
    AlreadyMarked(BitNameSeqId),
    #[error("{0} didn't mark this name")]
    NotMarked(BitNameSeqId),
    #[error("there is no mark or recovery that the vault can stop")]
    NothingToStop,
    #[error("{friend} can sign again at mainchain height {next}")]
    FriendSignedRecently { friend: BitNameSeqId, next: u32 },
    #[error("{0} isn't backing a recovery")]
    NotBacking(BitNameSeqId),

    // Coins
    #[error("coins can't be sent to {0}")]
    CantBePaid(BitNameSeqId),
    #[error("a BitName can only hold bitcoin")]
    OnlyBitcoin,
    #[error(
        "a coin can only wait to be withdrawn as the first output of an \
         announcement, with the announced destinations and amount"
    )]
    InvalidWaitingOutput,
    #[error(
        "{in_sats} sats of {id}'s savings are spent, but only {out_sats} sats \
         stay in savings or are announced"
    )]
    SavingsMustWait {
        id: BitNameSeqId,
        in_sats: u64,
        out_sats: u64,
    },
    #[error(
        "a withdrawal to the mainchain from savings must return to savings"
    )]
    WithdrawalMustReturnToSavings,
    #[error("coin {0} is waiting to be withdrawn")]
    CoinIsWaiting(OutPoint),
    #[error("the withdrawal can be completed from mainchain height {0}")]
    WithdrawalNotReady(u32),
    #[error("exactly one waiting coin must be spent to complete a withdrawal")]
    NoWaitingCoin,
    #[error("the first outputs aren't the announced destinations")]
    WrongDestinations,
}
