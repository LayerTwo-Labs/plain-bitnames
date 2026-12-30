//! Consensus constants.
//!
//! All periods are counted in mainchain blocks, at 144 blocks per day.
//! Values that the spec tags as "(proposed)" are marked the same way here.

use crate::BitNameSeqId;

/// Number of sidechain blocks that must elapse before a BitName reservation
/// can be used in a registration transaction.
pub const MIN_RESERVATION_AGE: u32 = 1;

/// Maximum age of a BitName reservation, in mainchain blocks. Reservations
/// become unspendable after they reach this age. For the same period, an older
/// reservation can still claim a new name, so its row is frozen.
pub const MAX_RESERVATION_AGE: u32 = 432;

pub const DAY: u32 = 144;
pub const WEEK: u32 = 7 * DAY;
pub const MONTH: u32 = 30 * DAY;

/// Wait before an unlock takes effect
pub const UNLOCK_DELAY: u32 = MONTH;
/// Total wait before an unlock takes effect, if friends contested it
pub const CONTESTED_UNLOCK_DELAY: u32 = 2 * MONTH;
/// Wait before a change to the owner key, a group's members, the vault or the
/// name takes effect
pub const CHANGE_DELAY: u32 = MONTH;
/// Wait before a change to the units that friends need takes effect.
/// (proposed)
pub const UNITS_NEEDED_DELAY: u32 = 20 * WEEK;
/// Minimum time between two name changes: 6 months. (proposed)
pub const MIN_NAME_CHANGE_GAP: u32 = 6 * MONTH;
/// How long a change to a vault's own vault or members stops anyone from
/// skipping a wait. (proposed)
pub const RECENT_VAULT_CHANGE: u32 = MONTH;

/// Time between a friend's recovery messages
pub const FRIEND_MESSAGE_GAP: u32 = WEEK;
/// A recovery lapses if nobody signs for it for this long. (proposed)
pub const RECOVERY_LAPSE: u32 = 4 * WEEK;
/// Backing a loser this recently counts as fighting the winner. (proposed)
pub const RECENT_WITHDRAWAL: u32 = WEEK;

/// Units that the live key can move in a week, over all friends
pub const WEEKLY_UNITS: u32 = 5;
/// Units that a single friend can change by in a week, in the housekeeping
/// week after friends win a recovery and at all other times
pub const WEEKLY_UNITS_PER_FRIEND: u32 = 10;

/// Wait before anyone can complete a withdrawal from savings. (proposed)
pub const SAVINGS_DELAY: u32 = MONTH;
/// Total wait if a recovery is open when the first wait ends. (proposed)
pub const CONTESTED_SAVINGS_DELAY: u32 = 2 * MONTH;
/// How long a withdrawal can be completed after its wait. (proposed)
pub const SAVINGS_COMPLETION_WINDOW: u32 = MONTH;

/// Names registered less than 3 months ago are New. (proposed)
pub const NEW_NAME_AGE: u32 = 12_960;
/// Names registered less than 2 years ago are Young. (proposed)
pub const YOUNG_NAME_AGE: u32 = 105_120;
/// How long recent changes are kept. (proposed)
pub const RECENT_CHANGES_KEPT: u32 = 3 * MONTH;
/// How long undo data and replaced payloads are kept. (proposed)
pub const UNDO_KEPT: u32 = 4_320;

/// Most signatures and listed names in a transaction. (proposed)
pub const MAX_TX_SIGNATURES_AND_NAMES: usize = 1_000;
/// Most signatures in a block. (proposed)
pub const MAX_BLOCK_SIGNATURES: usize = 60_000;

/// The BitName that can assign ICANN names
pub const ICANN_SUPERKEY_ID: BitNameSeqId = BitNameSeqId::new(1);
/// The BitName that holds Pre-Registered names
pub const PRE_REGISTERED_OWNER_ID: BitNameSeqId = BitNameSeqId::new(2);
/// The Admin names are rows 1 to 11
pub const LAST_ADMIN_ID: u32 = 11;
