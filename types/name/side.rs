//! What a node stores beside a BitName's row, for names with something in
//! progress

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    BitName, BitNameSeqId, constants,
    name::{
        Friend, NameRow, NameRowInfo, Owner, PendingKind, StoredState,
        UnitsNeeded,
    },
    state::BitNameReservationPosition,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub enum Change {
    Unlock,
    Owner(Owner),
    Vault(Option<BitNameSeqId>),
    UnitsNeeded(UnitsNeeded),
    Name {
        name_hash: BitName,
        /// Position of the reservation that was spent for the new name
        reservation: BitNameReservationPosition,
    },
}

impl Change {
    pub fn kind(&self) -> PendingKind {
        match self {
            Self::Unlock => PendingKind::Unlock,
            Self::Owner(_) => PendingKind::Owner,
            Self::Vault(_) => PendingKind::Vault,
            Self::UnitsNeeded(_) => PendingKind::UnitsNeeded,
            Self::Name { .. } => PendingKind::Name,
        }
    }
}

/// A change that was announced and hasn't taken effect yet
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct PendingChange {
    pub change: Change,
    /// Mainchain height at which the change was announced
    pub started: u32,
    /// Mainchain height at which the change takes effect
    pub due: u32,
}

/// While an older reservation can still claim a new name, the row is frozen
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct Contest {
    pub reservation: BitNameReservationPosition,
    /// Last mainchain height at which the row is frozen
    pub frozen_through: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct Mark {
    pub by: BitNameSeqId,
    /// The vault can only clear a mark that was set while it was the vault
    pub vault_at_start: Option<BitNameSeqId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct Contribution {
    pub friend: BitNameSeqId,
    /// Sum of the friend's units over all of their messages
    pub units: u32,
}

/// An open recovery by friends
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct Recovery {
    /// Proposed new live key or group
    pub owner: Owner,
    pub started_by: BitNameSeqId,
    pub started: u32,
    pub last_signed: u32,
    /// The vault can only stop a recovery that began while it was the vault
    pub vault_at_start: Option<BitNameSeqId>,
    /// The friends list goes back to this if the recovery wins
    pub friends_at_start: Vec<Friend>,
    pub contributions: Vec<Contribution>,
}

impl Recovery {
    pub fn total_units(&self) -> u32 {
        self.contributions
            .iter()
            .map(|contribution| contribution.units)
            .sum()
    }

    pub fn has_contribution(&self, friend: BitNameSeqId) -> bool {
        self.contributions
            .iter()
            .any(|contribution| contribution.friend == friend)
    }
}

/// A friend that stopped backing a recovery
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct RecoveryWithdrawal {
    pub friend: BitNameSeqId,
    pub owner: Owner,
    pub height: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct FriendMessage {
    pub friend: BitNameSeqId,
    pub height: u32,
}

/// A recent change to a friend's units
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct UnitChange {
    pub friend: BitNameSeqId,
    pub height: u32,
    /// Absolute difference
    pub units: u8,
    /// Made during a housekeeping week
    pub housekeeping: bool,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub enum RecentChangeKind {
    Sale,
    NameChange,
    OwnerChange,
    VaultReset,
    Recovery,
    UnlockedByBothKeys,
    IcannAssignment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct RecentChange {
    pub kind: RecentChangeKind,
    pub height: u32,
}

/// Everything stored beside a row. Names with nothing in progress have none.
#[derive(
    Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub struct NameSide {
    pub contest: Option<Contest>,
    pub pending: Vec<PendingChange>,
    pub marks: Vec<Mark>,
    /// Open recoveries, oldest first
    pub recoveries: Vec<Recovery>,
    pub recovery_withdrawals: Vec<RecoveryWithdrawal>,
    /// When each friend last signed for a recovery
    pub friend_messages: Vec<FriendMessage>,
    pub unit_changes: Vec<UnitChange>,
    /// Start of the week after friends won a recovery
    pub housekeeping_since: Option<u32>,
    pub recent: Vec<RecentChange>,
    /// Last change to this name's own vault or members
    pub vault_changed: Option<u32>,
    /// Row that keeps this name's previous name
    pub previous_name: Option<BitNameSeqId>,
    pub last_name_change: Option<u32>,
}

impl NameSide {
    pub fn pending(&self, kind: PendingKind) -> Option<&PendingChange> {
        self.pending
            .iter()
            .find(|pending| pending.change.kind() == kind)
    }

    pub fn is_frozen(&self, main_height: u32) -> bool {
        self.contest
            .as_ref()
            .is_some_and(|contest| main_height <= contest.frozen_through)
    }

    pub fn in_housekeeping(&self, main_height: u32) -> bool {
        self.housekeeping_since.is_some_and(|since| {
            main_height.saturating_sub(since) < constants::WEEK
        })
    }

    /// The state to store for a name that isn't Unlocked
    pub fn locked_state(&self) -> StoredState {
        if !self.recoveries.is_empty() {
            StoredState::Disputed
        } else if !self.marks.is_empty() {
            StoredState::Compromised
        } else if self.pending(PendingKind::Unlock).is_some() {
            StoredState::Unlocking
        } else {
            StoredState::Locked
        }
    }
}

/// States that tell others how far to trust a name, most urgent first.
/// The last three describe a role.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    ToSchema,
)]
pub enum NameState {
    PreviousName,
    PreRegistered,
    Compromised,
    Disputed,
    Recovering,
    RecentChange,
    Unlocking,
    IcannFormatted,
    Unlocked,
    New,
    Young,
    Healthy,
    IcannSuperkey,
    Admin,
    Multisig,
}

impl std::fmt::Display for NameState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::PreviousName => "Previous Name",
            Self::PreRegistered => "Pre-Registered",
            Self::Compromised => "Compromised",
            Self::Disputed => "Disputed",
            Self::Recovering => "Recovering",
            Self::RecentChange => "Recent Change",
            Self::Unlocking => "Unlocking",
            Self::IcannFormatted => "ICANN Formatted",
            Self::Unlocked => "Unlocked",
            Self::New => "New",
            Self::Young => "Young",
            Self::Healthy => "Healthy",
            Self::IcannSuperkey => "ICANN Superkey",
            Self::Admin => "Admin",
            Self::Multisig => "Multisig",
        };
        f.write_str(s)
    }
}

/// Every state that applies to a name, most urgent first.
/// `registered` is the mainchain height at which it was registered.
/// `plain_name` is known on nodes that keep table 2.
pub fn name_states(
    row: &NameRow,
    side: &NameSide,
    registered: Option<u32>,
    main_height: u32,
    plain_name: Option<&str>,
) -> Vec<NameState> {
    let age = registered.map(|height| main_height.saturating_sub(height));
    let mut res = Vec::new();
    let previous = row.status.state == StoredState::Previous;
    let pre_registered = row.owned_by().is_some();
    let mut warning = previous || pre_registered;
    if previous {
        res.push(NameState::PreviousName);
    }
    if pre_registered {
        res.push(NameState::PreRegistered);
    }
    let mut push = |state, applies: bool, is_warning: bool| {
        if applies {
            res.push(state);
            warning |= is_warning;
        }
    };
    push(NameState::Compromised, !side.marks.is_empty(), true);
    push(NameState::Disputed, !side.recoveries.is_empty(), true);
    push(
        NameState::Recovering,
        side.in_housekeeping(main_height)
            || side.recent.iter().any(|recent| {
                recent.kind == RecentChangeKind::Recovery
                    && main_height.saturating_sub(recent.height)
                        < constants::WEEK
            }),
        true,
    );
    push(
        NameState::RecentChange,
        side.recent.iter().any(|recent| {
            main_height.saturating_sub(recent.height) < constants::MONTH
        }),
        true,
    );
    push(
        NameState::Unlocking,
        side.pending(PendingKind::Unlock).is_some(),
        true,
    );
    push(
        NameState::IcannFormatted,
        row.status.icann || plain_name.is_some_and(super::is_icann_name),
        true,
    );
    push(NameState::Unlocked, row.is_unlocked(), true);
    let is_new = age.is_some_and(|age| age < constants::NEW_NAME_AGE);
    push(NameState::New, is_new, true);
    push(
        NameState::Young,
        !is_new && age.is_some_and(|age| age < constants::YOUNG_NAME_AGE),
        true,
    );
    if !warning {
        res.push(NameState::Healthy);
    }
    if row.id == constants::ICANN_SUPERKEY_ID {
        res.push(NameState::IcannSuperkey);
    }
    if row.is_admin() {
        res.push(NameState::Admin);
    }
    if matches!(row.owner(), Some(Owner::Group { .. })) {
        res.push(NameState::Multisig);
    }
    res
}

/// A withdrawal from savings that was announced
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct WaitingWithdrawal {
    pub announced: u32,
    /// First mainchain height at which anyone can complete it
    pub ready: u32,
    /// Whether the first wait has ended. If a recovery was open then, `ready`
    /// was moved.
    pub first_wait_ended: bool,
}

impl WaitingWithdrawal {
    /// Last mainchain height at which it can be completed. Afterwards the
    /// coins count as savings again.
    pub fn expires(&self) -> u32 {
        self.ready
            .saturating_add(constants::SAVINGS_COMPLETION_WINDOW)
    }
}

/// Everything a node knows about a name
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct NameInfo {
    /// Plaintext name, on nodes that keep table 2
    pub plain_name: Option<String>,
    /// Every state that applies, most urgent first
    pub states: Vec<NameState>,
    pub row: NameRowInfo,
    /// Mainchain height at which the name was registered
    pub registered: Option<u32>,
    /// Mainchain height that `states` were calculated at
    pub main_height: u32,
    pub side: NameSide,
}
