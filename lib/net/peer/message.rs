//! P2P message types

use std::{collections::HashSet, num::NonZeroUsize};

use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};

use crate::{
    net::peer::{PeerState, PeerStateId},
    payloads::NameData,
    types::{
        AuthorizedTransaction, BitNameSeqId, Block, BlockHash, Header, Network,
        Tip, Txid,
    },
};

pub const MAGIC_BYTES_LEN: usize = 4;

pub type MagicBytes = [u8; MAGIC_BYTES_LEN];

// First 4 bytes are the US-TTY (LSB left) Baudot–Murray code for "BTNM2",
// where 2 is the letter W, so that nodes of the first chain don't connect.
// The least significant bits of the 4th byte encode the network
// identifier.
pub const fn magic_bytes(network: Network) -> MagicBytes {
    const PREFIX: [u8; 4] =
        [0b1100_1100, 0b0001_1001, 0b1100_1001, 0b1000_0000];
    const fn network_identifier(network: Network) -> u8 {
        match network {
            Network::Regtest => 0b0000_0000,
            Network::Signet => 0b0000_0001,
            Network::Forknet => 0b0000_0010,
            // Network::Alphanet => 0b0000_0011,
            // Network::Betanet => 0b0000_0100,
            Network::Mainnet => 0b0000_0101,
        }
    }
    let mut res = PREFIX;
    *res.last_mut().unwrap() |= network_identifier(network);
    res
}

#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct Heartbeat(pub PeerState);

#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct GetBlockRequest {
    pub block_hash: BlockHash,
    /// Mainchain descendant tip that we are requesting the block to reach.
    /// Only relevant for the requester, so serialization is skipped
    #[borsh(skip)]
    #[serde(skip)]
    pub descendant_tip: Option<Tip>,
    /// Ancestor block. If no bodies are missing between `descendant_tip`
    /// and `ancestor`, then `descendant_tip` is ready to apply.
    /// Only relevant for the requester, so serialization is skipped
    #[borsh(skip)]
    #[serde(skip)]
    pub ancestor: Option<BlockHash>,
    /// Only relevant for the requester, so serialization is skipped
    #[borsh(skip)]
    #[serde(skip)]
    pub peer_state_id: Option<PeerStateId>,
}

impl GetBlockRequest {
    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        // 10MB limit for blocks
        NonZeroUsize::new(10 * 1024 * 1024).unwrap()
    }
}

/// Request headers up to [`end`]
#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct GetHeadersRequest {
    /// Request headers AFTER (not including) the first ancestor found in
    /// the specified list, if such an ancestor exists.
    pub start: HashSet<BlockHash>,
    pub end: BlockHash,
    /// Height is only relevant for the requester,
    /// so serialization is skipped
    #[borsh(skip)]
    #[serde(skip)]
    pub height: Option<u32>,
    /// Only relevant for the requester, so serialization is skipped
    #[borsh(skip)]
    #[serde(skip)]
    pub peer_state_id: Option<PeerStateId>,
}

impl GetHeadersRequest {
    /// Hard cap on the bytes to read in a response, regardless of the
    /// requested height. Bounds memory use (and the response read timeout)
    /// even if an unreasonably large height is used to size the read budget.
    const MAX_READ_RESPONSE_LIMIT: NonZeroUsize =
        NonZeroUsize::new(64 * 1024 * 1024).unwrap();

    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        // 2KB limit per header
        const READ_HEADER_LIMIT: NonZeroUsize =
            NonZeroUsize::new(2048).unwrap();
        let expected_headers = (self.height.expect(
            "GetHeaders height should always be Some in an outbound request",
        ) as usize)
            .saturating_add(1);
        let limit = NonZeroUsize::new(expected_headers)
            .unwrap()
            .saturating_mul(READ_HEADER_LIMIT);
        if limit.get() > Self::MAX_READ_RESPONSE_LIMIT.get() {
            Self::MAX_READ_RESPONSE_LIMIT
        } else {
            limit
        }
    }
}

#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct PushTransactionRequest {
    pub transaction: AuthorizedTransaction,
}

impl PushTransactionRequest {
    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        // 256B limit per tx ack (response size is ~192)
        NonZeroUsize::new(256).unwrap()
    }
}

/// Request plaintext names and payloads
#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct GetNameDataRequest {
    pub ids: Vec<BitNameSeqId>,
    /// Include the second payloads
    pub second: bool,
    /// Requests with the same hash are only sent once, but peers can learn
    /// more in the meantime. Only relevant for the requester, so
    /// serialization is skipped.
    #[serde(skip)]
    pub sequence: u64,
}

impl GetNameDataRequest {
    pub const MAX_IDS: usize = 500;

    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        NonZeroUsize::new((Self::MAX_IDS + 1) * NameData::MAX_SIZE).unwrap()
    }
}

/// Announce a plaintext name and its payloads
#[derive(BorshSerialize, Clone, Debug, Deserialize, Serialize)]
pub struct PushNameDataRequest {
    pub data: NameData,
    /// Only relevant for the sender, so serialization is skipped
    #[serde(skip)]
    pub sequence: u64,
}

impl PushNameDataRequest {
    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        NonZeroUsize::new(256).unwrap()
    }
}

#[derive(BorshSerialize, Clone, Debug)]
pub enum Request {
    GetBlock(GetBlockRequest),
    GetHeaders(GetHeadersRequest),
    PushTransaction(PushTransactionRequest),
    GetNameData(GetNameDataRequest),
    PushNameData(PushNameDataRequest),
}

impl Request {
    /// Limit bytes to read in a response to a request
    pub const fn read_response_limit(&self) -> NonZeroUsize {
        // TODO: Add constant for discriminant
        match self {
            Self::GetBlock(request) => request.read_response_limit(),
            Self::GetHeaders(request) => request.read_response_limit(),
            Self::PushTransaction(request) => request.read_response_limit(),
            Self::GetNameData(request) => request.read_response_limit(),
            Self::PushNameData(request) => request.read_response_limit(),
        }
    }
}

impl From<GetBlockRequest> for Request {
    fn from(request: GetBlockRequest) -> Self {
        Self::GetBlock(request)
    }
}

impl From<GetHeadersRequest> for Request {
    fn from(request: GetHeadersRequest) -> Self {
        Self::GetHeaders(request)
    }
}

impl From<PushTransactionRequest> for Request {
    fn from(request: PushTransactionRequest) -> Self {
        Self::PushTransaction(request)
    }
}

impl From<GetNameDataRequest> for Request {
    fn from(request: GetNameDataRequest) -> Self {
        Self::GetNameData(request)
    }
}

impl From<PushNameDataRequest> for Request {
    fn from(request: PushNameDataRequest) -> Self {
        Self::PushNameData(request)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum RequestMessageRef<'a> {
    Heartbeat(&'a Heartbeat),
    Request(&'a Request),
}

impl RequestMessageRef<'_> {
    /// Limit bytes to read in a response to a request.
    /// Returns `None` if no response is expected
    pub fn read_response_limit(&self) -> Option<NonZeroUsize> {
        // TODO: Add constant for discriminant
        match self {
            Self::Heartbeat(_) => None,
            Self::Request(request) => Some(request.read_response_limit()),
        }
    }
}

impl<'a> From<&'a Heartbeat> for RequestMessageRef<'a> {
    fn from(heartbeat: &'a Heartbeat) -> Self {
        Self::Heartbeat(heartbeat)
    }
}

impl<'a> From<&'a Request> for RequestMessageRef<'a> {
    fn from(request: &'a Request) -> Self {
        Self::Request(request)
    }
}

impl<'a> Serialize for RequestMessageRef<'a> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        enum Repr<'b> {
            Heartbeat(&'b Heartbeat),
            GetBlock(&'b GetBlockRequest),
            GetHeaders(&'b GetHeadersRequest),
            PushTransaction(&'b PushTransactionRequest),
            GetNameData(&'b GetNameDataRequest),
            PushNameData(&'b PushNameDataRequest),
        }

        let repr = match self {
            RequestMessageRef::Heartbeat(heartbeat) => {
                Repr::Heartbeat(heartbeat)
            }
            RequestMessageRef::Request(request) => match request {
                Request::GetBlock(request) => Repr::GetBlock(request),
                Request::GetHeaders(request) => Repr::GetHeaders(request),
                Request::PushTransaction(request) => {
                    Repr::PushTransaction(request)
                }
                Request::GetNameData(request) => Repr::GetNameData(request),
                Request::PushNameData(request) => Repr::PushNameData(request),
            },
        };
        repr.serialize(serializer)
    }
}

#[allow(clippy::duplicated_attributes)]
#[derive(transitive::Transitive, Debug)]
#[transitive(
    from(GetBlockRequest, Request),
    from(GetHeadersRequest, Request),
    from(PushTransactionRequest, Request),
    from(GetNameDataRequest, Request),
    from(PushNameDataRequest, Request)
)]
pub enum RequestMessage {
    Heartbeat(Heartbeat),
    Request(Request),
}

impl RequestMessage {
    pub fn as_ref<'a>(&'a self) -> RequestMessageRef<'a> {
        match self {
            Self::Heartbeat(heartbeat) => {
                RequestMessageRef::Heartbeat(heartbeat)
            }
            Self::Request(request) => RequestMessageRef::Request(request),
        }
    }
}

impl<'a> From<&'a RequestMessage> for RequestMessageRef<'a> {
    fn from(owned: &'a RequestMessage) -> Self {
        owned.as_ref()
    }
}

impl From<Heartbeat> for RequestMessage {
    fn from(heartbeat: Heartbeat) -> Self {
        Self::Heartbeat(heartbeat)
    }
}

impl From<Request> for RequestMessage {
    fn from(request: Request) -> Self {
        Self::Request(request)
    }
}

impl<'de> Deserialize<'de> for RequestMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        enum Repr {
            Heartbeat(Heartbeat),
            GetBlock(GetBlockRequest),
            GetHeaders(GetHeadersRequest),
            PushTransaction(PushTransactionRequest),
            GetNameData(GetNameDataRequest),
            PushNameData(PushNameDataRequest),
        }
        let res = match Repr::deserialize(deserializer)? {
            Repr::Heartbeat(heartbeat) => heartbeat.into(),
            Repr::GetBlock(request) => request.into(),
            Repr::GetHeaders(request) => request.into(),
            Repr::PushTransaction(request) => request.into(),
            Repr::GetNameData(request) => request.into(),
            Repr::PushNameData(request) => request.into(),
        };
        Ok(res)
    }
}

#[derive(educe::Educe, Serialize, Deserialize)]
#[educe(Debug)]
pub enum ResponseMessage {
    Block(Box<Block>),
    /// Headers, from start to end
    Headers(#[educe(Debug(method(ResponseMessage::fmt_headers)))] Vec<Header>),
    NoBlock {
        block_hash: BlockHash,
    },
    NoHeader {
        block_hash: BlockHash,
    },
    TransactionAccepted(Txid),
    TransactionRejected(Txid),
    /// What the peer knows about the requested names
    NameData(#[educe(Debug(ignore))] Vec<NameData>),
    NameDataReceived,
}

impl ResponseMessage {
    /// Format headers for `Debug` impl
    fn fmt_headers(
        headers: &Vec<Header>,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        if let [first, .., last] = headers.as_slice() {
            write!(f, "[{first:?}, .., {last:?}]")
        } else {
            std::fmt::Debug::fmt(headers, f)
        }
    }
}
