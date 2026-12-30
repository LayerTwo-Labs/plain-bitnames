//! The fixed 136-byte row that every node stores for each BitName

use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;

use crate::{
    BitName, BitNameSeqId, Hash, PublicKey, constants,
    util::serde::hexstr_human_readable,
};

/// Size of a row in bytes
pub const ROW_SIZE: usize = 136;
/// Number of slots for a vault, friends and multisig members
pub const N_SLOTS: usize = 7;
const SLOT_SIZE: usize = 5;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum Error {
    #[error("friends' units must be a multiple of 5 from 0 to 100, not {0}")]
    InvalidUnits(u8),
    #[error("invalid slot code {0}")]
    InvalidSlotCode(u8),
    #[error("invalid status byte {0:#010b}")]
    InvalidStatus(u8),
    #[error("a BitName row must be {ROW_SIZE} bytes, not {0}")]
    InvalidRowSize(usize),
    #[error("{0} is listed twice")]
    DuplicateId(BitNameSeqId),
    #[error("a BitName can't list itself")]
    ListsItself,
    #[error(
        "only {N_SLOTS} slots are available for members, vault and friends"
    )]
    TooManySlots,
    #[error("a {kind} group has {expected} members, not {received}")]
    WrongNumberOfMembers {
        kind: GroupKind,
        expected: usize,
        received: usize,
    },
    #[error("the owner key can't be the identity element")]
    IdentityKey,
}

/// Units in steps of 5, from 0 to 100
pub fn check_units(units: u8) -> Result<(), Error> {
    if units <= 100 && units.is_multiple_of(5) {
        Ok(())
    } else {
        Err(Error::InvalidUnits(units))
    }
}

#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
    ToSchema,
    strum::EnumIter,
)]
pub enum GroupKind {
    #[serde(rename = "2-of-3")]
    TwoOfThree,
    #[serde(rename = "3-of-5")]
    ThreeOfFive,
    #[serde(rename = "4-of-7")]
    FourOfSeven,
    #[serde(rename = "2-of-2")]
    TwoOfTwo,
    #[serde(rename = "3-of-3")]
    ThreeOfThree,
}

impl GroupKind {
    pub const fn threshold(self) -> usize {
        match self {
            Self::TwoOfThree | Self::TwoOfTwo => 2,
            Self::ThreeOfFive | Self::ThreeOfThree => 3,
            Self::FourOfSeven => 4,
        }
    }

    pub const fn n_members(self) -> usize {
        match self {
            Self::TwoOfTwo => 2,
            Self::TwoOfThree | Self::ThreeOfThree => 3,
            Self::ThreeOfFive => 5,
            Self::FourOfSeven => 7,
        }
    }

    const fn slot_code(self) -> u8 {
        match self {
            Self::TwoOfThree => 22,
            Self::ThreeOfFive => 23,
            Self::FourOfSeven => 24,
            Self::TwoOfTwo => 25,
            Self::ThreeOfThree => 26,
        }
    }
}

impl std::fmt::Display for GroupKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-of-{}", self.threshold(), self.n_members())
    }
}

impl std::str::FromStr for GroupKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use strum::IntoEnumIterator as _;
        Self::iter()
            .find(|kind| kind.to_string() == s)
            .ok_or_else(|| format!("unknown group type `{s}`"))
    }
}

#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub struct Friend {
    pub id: BitNameSeqId,
    /// 0 to 100, in steps of 5
    pub units: u8,
}

/// One of the 7 slots of a row
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Slot {
    #[default]
    Empty,
    Vault(BitNameSeqId),
    Friend(Friend),
    Member(GroupKind, BitNameSeqId),
    /// The Admin name that holds a Pre-Registered name
    OwnedBy(BitNameSeqId),
}

impl Slot {
    pub fn id(&self) -> Option<BitNameSeqId> {
        match self {
            Self::Empty => None,
            Self::Vault(id)
            | Self::Friend(Friend { id, units: _ })
            | Self::Member(_, id)
            | Self::OwnedBy(id) => Some(*id),
        }
    }

    fn to_bytes(self) -> [u8; SLOT_SIZE] {
        let code = match self {
            Self::Empty => 0,
            Self::Vault(_) => 1,
            Self::Friend(Friend { units: 0, .. }) => 27,
            Self::Friend(Friend { units, .. }) => units / 5 + 1,
            Self::Member(kind, _) => kind.slot_code(),
            Self::OwnedBy(_) => 28,
        };
        let id = self.id().unwrap_or(BitNameSeqId::NONE);
        let mut res = [0; SLOT_SIZE];
        res[0] = code;
        res[1..].copy_from_slice(&id.to_u32().to_be_bytes());
        res
    }

    fn from_bytes(bytes: [u8; SLOT_SIZE]) -> Result<Self, Error> {
        let [code, id @ ..] = bytes;
        let id = BitNameSeqId::new(u32::from_be_bytes(id));
        if (code == 0) != (id == BitNameSeqId::NONE) {
            return Err(Error::InvalidSlotCode(code));
        }
        let member = |kind| Ok(Self::Member(kind, id));
        match code {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Vault(id)),
            2..=21 => Ok(Self::Friend(Friend {
                id,
                units: (code - 1) * 5,
            })),
            22 => member(GroupKind::TwoOfThree),
            23 => member(GroupKind::ThreeOfFive),
            24 => member(GroupKind::FourOfSeven),
            25 => member(GroupKind::TwoOfTwo),
            26 => member(GroupKind::ThreeOfThree),
            27 => Ok(Self::Friend(Friend { id, units: 0 })),
            28 => Ok(Self::OwnedBy(id)),
            29..=255 => Err(Error::InvalidSlotCode(code)),
        }
    }
}

/// The state that is stored in the status byte. Every other state is
/// calculated.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub enum StoredState {
    Unlocked,
    Locked,
    Unlocking,
    Compromised,
    Disputed,
    Previous,
}

/// Units that friends need in order to replace the live key
#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
)]
#[serde(into = "u32", try_from = "u32")]
pub enum UnitsNeeded {
    N100,
    N140,
    #[default]
    N180,
    N240,
    N320,
    N400,
    N500,
    N1000,
}

impl UnitsNeeded {
    pub const ALL: [Self; 8] = [
        Self::N100,
        Self::N140,
        Self::N180,
        Self::N240,
        Self::N320,
        Self::N400,
        Self::N500,
        Self::N1000,
    ];

    pub const fn units(self) -> u32 {
        match self {
            Self::N100 => 100,
            Self::N140 => 140,
            Self::N180 => 180,
            Self::N240 => 240,
            Self::N320 => 320,
            Self::N400 => 400,
            Self::N500 => 500,
            Self::N1000 => 1000,
        }
    }
}

impl utoipa::PartialSchema for UnitsNeeded {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::Schema> {
        <u32 as utoipa::PartialSchema>::schema()
    }
}

impl ToSchema for UnitsNeeded {
    fn name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("UnitsNeeded")
    }
}

impl From<UnitsNeeded> for u32 {
    fn from(units_needed: UnitsNeeded) -> Self {
        units_needed.units()
    }
}

impl TryFrom<u32> for UnitsNeeded {
    type Error = String;

    fn try_from(units: u32) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|units_needed| units_needed.units() == units)
            .ok_or_else(|| {
                format!(
                    "units needed must be 100, 140, 180, 240, 320, 400, 500 \
                     or 1000, not {units}"
                )
            })
    }
}

impl std::fmt::Display for UnitsNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.units().fmt(f)
    }
}

impl std::str::FromStr for UnitsNeeded {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<u32>()
            .map_err(|err| err.to_string())
            .and_then(Self::try_from)
    }
}

/// The status byte
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub struct Status {
    pub state: StoredState,
    /// Assigned by the ICANN Superkey
    pub icann: bool,
    pub units_needed: UnitsNeeded,
}

impl Status {
    const ICANN_BIT: u8 = 1 << 3;
    const UNITS_NEEDED_SHIFT: u8 = 4;

    /// Bits 0-2 hold the stored state, bit 3 the ICANN flag, and bits 4-6 the
    /// units that friends need. Bit 7 is spare.
    fn to_byte(self) -> u8 {
        let state = self.state as u8;
        let icann = if self.icann { Self::ICANN_BIT } else { 0 };
        state | icann | ((self.units_needed as u8) << Self::UNITS_NEEDED_SHIFT)
    }

    fn from_byte(byte: u8) -> Result<Self, Error> {
        let state = match byte & 0b111 {
            0 => StoredState::Unlocked,
            1 => StoredState::Locked,
            2 => StoredState::Unlocking,
            3 => StoredState::Compromised,
            4 => StoredState::Disputed,
            5 => StoredState::Previous,
            _ => return Err(Error::InvalidStatus(byte)),
        };
        let units_needed = UnitsNeeded::ALL
            .get((byte >> Self::UNITS_NEEDED_SHIFT) as usize)
            .ok_or(Error::InvalidStatus(byte))?;
        Ok(Self {
            state,
            icann: byte & Self::ICANN_BIT != 0,
            units_needed: *units_needed,
        })
    }
}

/// What controls a BitName: a single live key, or a group of other BitNames
#[derive(
    BorshSerialize,
    Clone,
    Debug,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub enum Owner {
    Key(PublicKey),
    Group {
        kind: GroupKind,
        members: Vec<BitNameSeqId>,
    },
}

impl Owner {
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Key(key) => {
                if key.compress().0.to_bytes() == [0; 32] {
                    return Err(Error::IdentityKey);
                }
            }
            Self::Group { kind, members } => {
                if members.len() != kind.n_members() {
                    return Err(Error::WrongNumberOfMembers {
                        kind: *kind,
                        expected: kind.n_members(),
                        received: members.len(),
                    });
                }
            }
        }
        Ok(())
    }

    pub fn members(&self) -> &[BitNameSeqId] {
        match self {
            Self::Key(_) => &[],
            Self::Group { members, .. } => members,
        }
    }
}

/// Everything that a registration or a sale sets at once
#[derive(
    BorshSerialize,
    Clone,
    Debug,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub struct NameSetup {
    pub owner: Owner,
    #[serde(default)]
    pub vault: Option<BitNameSeqId>,
    #[serde(default)]
    pub friends: Vec<Friend>,
    #[serde(default)]
    pub units_needed: UnitsNeeded,
}

impl NameSetup {
    pub fn key(key: PublicKey) -> Self {
        Self {
            owner: Owner::Key(key),
            vault: None,
            friends: Vec::new(),
            units_needed: UnitsNeeded::default(),
        }
    }

    /// The stored state that this setup starts in: setting up friends or a
    /// vault locks the name.
    pub fn initial_state(&self) -> StoredState {
        if self.vault.is_some() || !self.friends.is_empty() {
            StoredState::Locked
        } else {
            StoredState::Unlocked
        }
    }
}

/// A row of table 1
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameRow {
    pub id: BitNameSeqId,
    pub name_hash: BitName,
    /// Compressed ristretto255 key. All zeros for a multisig, Pre-Registered
    /// or Previous name.
    pub owner_key: [u8; 32],
    /// BLAKE3 of the first payload. All zeros means none.
    pub payload_hash: Hash,
    pub slots: [Slot; N_SLOTS],
    pub status: Status,
}

impl NameRow {
    pub const NO_KEY: [u8; 32] = [0; 32];

    pub fn new(
        id: BitNameSeqId,
        name_hash: BitName,
        payload_hash: Hash,
        setup: &NameSetup,
    ) -> Result<Self, Error> {
        let mut res = Self {
            id,
            name_hash,
            owner_key: Self::NO_KEY,
            payload_hash,
            slots: Default::default(),
            status: Status {
                state: setup.initial_state(),
                icann: false,
                units_needed: setup.units_needed,
            },
        };
        res.set_control(&setup.owner, setup.vault, &setup.friends)?;
        Ok(res)
    }

    /// Row for a name held by an Admin name until it is released
    pub fn pre_registered(
        id: BitNameSeqId,
        name_hash: BitName,
        admin: BitNameSeqId,
    ) -> Self {
        let mut slots = [Slot::Empty; N_SLOTS];
        slots[0] = Slot::OwnedBy(admin);
        Self {
            id,
            name_hash,
            owner_key: Self::NO_KEY,
            payload_hash: Hash::default(),
            slots,
            status: Status {
                state: StoredState::Locked,
                icann: false,
                units_needed: UnitsNeeded::default(),
            },
        }
    }

    /// Row for an old name that points to the BitName that gave it up
    pub fn previous(
        id: BitNameSeqId,
        name_hash: BitName,
        renamed: BitNameSeqId,
    ) -> Self {
        let mut slots = [Slot::Empty; N_SLOTS];
        slots[0] = Slot::Friend(Friend {
            id: renamed,
            units: 0,
        });
        Self {
            id,
            name_hash,
            owner_key: Self::NO_KEY,
            payload_hash: Hash::default(),
            slots,
            status: Status {
                state: StoredState::Previous,
                icann: false,
                units_needed: UnitsNeeded::default(),
            },
        }
    }

    pub fn to_bytes(&self) -> [u8; ROW_SIZE] {
        let mut res = [0; ROW_SIZE];
        res[..32].copy_from_slice(&self.name_hash.0);
        res[32..64].copy_from_slice(&self.owner_key);
        res[64..96].copy_from_slice(&self.payload_hash);
        res[96..100].copy_from_slice(&self.id.to_u32().to_be_bytes());
        for (chunk, slot) in
            res[100..135].chunks_exact_mut(SLOT_SIZE).zip(&self.slots)
        {
            chunk.copy_from_slice(&slot.to_bytes());
        }
        res[135] = self.status.to_byte();
        res
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; ROW_SIZE] = bytes
            .try_into()
            .map_err(|_| Error::InvalidRowSize(bytes.len()))?;
        let array = |start: usize| -> [u8; 32] {
            bytes[start..start + 32].try_into().unwrap()
        };
        let mut slots = [Slot::Empty; N_SLOTS];
        for (slot, chunk) in slots
            .iter_mut()
            .zip(bytes[100..135].chunks_exact(SLOT_SIZE))
        {
            *slot = Slot::from_bytes(chunk.try_into().unwrap())?;
        }
        Ok(Self {
            id: BitNameSeqId::new(u32::from_be_bytes(
                bytes[96..100].try_into().unwrap(),
            )),
            name_hash: BitName(array(0)),
            owner_key: array(32),
            payload_hash: array(64),
            slots,
            status: Status::from_byte(bytes[135])?,
        })
    }

    /// What controls this name. `None` for Pre-Registered and Previous names,
    /// and for placeholder rows that nobody can sign for.
    pub fn owner(&self) -> Option<Owner> {
        let mut kind = None;
        let mut members = Vec::new();
        for slot in &self.slots {
            if let Slot::Member(member_kind, id) = slot {
                kind = Some(*member_kind);
                members.push(*id);
            }
        }
        if let Some(kind) = kind {
            return Some(Owner::Group { kind, members });
        }
        if self.owner_key == Self::NO_KEY {
            return None;
        }
        PublicKey::try_from(self.owner_key).ok().map(Owner::Key)
    }

    pub fn vault(&self) -> Option<BitNameSeqId> {
        self.slots.iter().find_map(|slot| match slot {
            Slot::Vault(id) => Some(*id),
            _ => None,
        })
    }

    /// Friends in slot order, including friends with 0 units.
    /// Empty for a Previous name.
    pub fn friends(&self) -> Vec<Friend> {
        if self.status.state == StoredState::Previous {
            return Vec::new();
        }
        self.slots
            .iter()
            .filter_map(|slot| match slot {
                Slot::Friend(friend) => Some(*friend),
                _ => None,
            })
            .collect()
    }

    /// Units of a friend. `None` if `id` isn't a friend.
    pub fn friend_units(&self, id: BitNameSeqId) -> Option<u8> {
        self.friends()
            .into_iter()
            .find_map(|friend| (friend.id == id).then_some(friend.units))
    }

    /// The Admin name that holds this Pre-Registered name
    pub fn owned_by(&self) -> Option<BitNameSeqId> {
        self.slots.iter().find_map(|slot| match slot {
            Slot::OwnedBy(id) => Some(*id),
            _ => None,
        })
    }

    /// For a Previous name, the BitName that used to have it
    pub fn renamed_to(&self) -> Option<BitNameSeqId> {
        if self.status.state == StoredState::Previous {
            self.slots[0].id()
        } else {
            None
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.status.state == StoredState::Unlocked
    }

    pub fn is_admin(&self) -> bool {
        self.id.to_u32() <= constants::LAST_ADMIN_ID
    }

    /// Set the owner, vault and friends. Leaves the row unchanged on error.
    pub fn set_control(
        &mut self,
        owner: &Owner,
        vault: Option<BitNameSeqId>,
        friends: &[Friend],
    ) -> Result<(), Error> {
        let () = owner.validate()?;
        let mut new_slots = Vec::with_capacity(N_SLOTS);
        let owner_key = match owner {
            Owner::Key(key) => key.compress().0.to_bytes(),
            Owner::Group { kind, members } => {
                new_slots
                    .extend(members.iter().map(|id| Slot::Member(*kind, *id)));
                Self::NO_KEY
            }
        };
        new_slots.extend(vault.map(Slot::Vault));
        for friend in friends {
            let () = check_units(friend.units)?;
            new_slots.push(Slot::Friend(*friend));
        }
        if new_slots.len() > N_SLOTS {
            return Err(Error::TooManySlots);
        }
        for (index, slot) in new_slots.iter().enumerate() {
            let id = slot.id().unwrap_or(BitNameSeqId::NONE);
            if id == self.id {
                return Err(Error::ListsItself);
            }
            if new_slots[..index]
                .iter()
                .any(|other| other.id() == Some(id))
            {
                return Err(Error::DuplicateId(id));
            }
        }
        self.owner_key = owner_key;
        self.slots = Default::default();
        self.slots[..new_slots.len()].copy_from_slice(&new_slots);
        Ok(())
    }
}

/// JSON form of a [`NameRow`]
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct NameRowInfo {
    pub id: BitNameSeqId,
    /// Position of the row: the plain number behind the scrambled ID
    pub number: u32,
    pub name_hash: BitName,
    pub owner: Option<Owner>,
    #[schema(value_type = String)]
    #[serde(with = "hexstr_human_readable")]
    pub payload_hash: Hash,
    pub vault: Option<BitNameSeqId>,
    pub friends: Vec<Friend>,
    /// Admin name that holds this Pre-Registered name
    pub owned_by: Option<BitNameSeqId>,
    /// For a Previous name, the BitName that used to have it
    pub renamed_to: Option<BitNameSeqId>,
    pub status: Status,
}

impl From<&NameRow> for NameRowInfo {
    fn from(row: &NameRow) -> Self {
        Self {
            id: row.id,
            number: row.id.to_u32(),
            name_hash: row.name_hash,
            owner: row.owner(),
            payload_hash: row.payload_hash,
            vault: row.vault(),
            friends: row.friends(),
            owned_by: row.owned_by(),
            renamed_to: row.renamed_to(),
            status: row.status,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn id(id: u32) -> BitNameSeqId {
        BitNameSeqId::new(id)
    }

    fn key(n: u64) -> PublicKey {
        PublicKey::from_secret_key(&curve25519_dalek::Scalar::from(n))
    }

    #[test]
    fn row_roundtrip() {
        let setup = NameSetup {
            owner: Owner::Group {
                kind: GroupKind::TwoOfThree,
                members: vec![id(3), id(4), id(5)],
            },
            vault: Some(id(6)),
            friends: vec![
                Friend {
                    id: id(7),
                    units: 0,
                },
                Friend {
                    id: id(8),
                    units: 100,
                },
            ],
            units_needed: UnitsNeeded::N1000,
        };
        let row =
            NameRow::new(id(0x01020304), BitName([7; 32]), [8; 32], &setup)
                .unwrap();
        let bytes = row.to_bytes();
        assert_eq!(bytes.len(), 136);
        // slot codes from the spec
        assert_eq!(bytes[100], 22);
        assert_eq!(bytes[115], 1);
        assert_eq!(bytes[120], 27);
        assert_eq!(bytes[125], 21);
        assert_eq!(NameRow::from_bytes(&bytes).unwrap(), row);
        assert_eq!(row.owner(), Some(setup.owner));

        let pre_registered =
            NameRow::pre_registered(id(12), BitName([1; 32]), id(2));
        let bytes = pre_registered.to_bytes();
        assert_eq!(bytes[100], 28);
        assert_eq!(NameRow::from_bytes(&bytes).unwrap(), pre_registered);
        assert_eq!(pre_registered.owner(), None);
    }

    #[test]
    fn invalid_rows_are_rejected() {
        let row = NameRow::new(
            id(20),
            BitName([7; 32]),
            [0; 32],
            &NameSetup::key(key(1)),
        )
        .unwrap();
        for code in 29..=255 {
            let mut bytes = row.to_bytes();
            bytes[100] = code;
            bytes[104] = 1;
            assert_eq!(
                NameRow::from_bytes(&bytes),
                Err(Error::InvalidSlotCode(code))
            );
        }
        let mut bytes = row.to_bytes();
        bytes[135] = 6;
        assert_eq!(NameRow::from_bytes(&bytes), Err(Error::InvalidStatus(6)));

        let friend = |n| Friend {
            id: id(n),
            units: 20,
        };
        let owner = Owner::Key(key(1));
        let mut changed = row.clone();
        assert_eq!(
            changed.set_control(&owner, Some(id(3)), &[friend(3)]),
            Err(Error::DuplicateId(id(3)))
        );
        assert_eq!(
            changed.set_control(&owner, None, &[friend(20)]),
            Err(Error::ListsItself)
        );
        let eight: Vec<_> = (1..=8).map(friend).collect();
        assert_eq!(
            changed.set_control(&owner, None, &eight),
            Err(Error::TooManySlots)
        );
        let identity = PublicKey::try_from([0; 32]).unwrap();
        assert_eq!(
            changed.set_control(&Owner::Key(identity), None, &[]),
            Err(Error::IdentityKey)
        );
        assert_eq!(changed, row);
    }
}
