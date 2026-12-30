//! Task to manage peers and their responses

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use error_fatality::{Fatality as _, Nested as _, Split};
use fallible_iterator::{FallibleIterator, IteratorExt};
use futures::{
    StreamExt,
    channel::{
        mpsc::{self, UnboundedReceiver, UnboundedSender},
        oneshot,
    },
    stream,
};
use rand::{RngExt as _, SeedableRng, rngs::ChaCha20Rng};
use sneed::{EnvError, RwTxn, RwTxnError};
use tokio::task::{self, JoinHandle};
use tokio_stream::StreamNotifyClose;

use crate::{
    archive::{self, Archive},
    mempool::{self, MemPool},
    net::{
        self, Net, PeerConnectionInfo, PeerConnectionMessage, PeerInfoRx,
        PeerRequest, PeerResponse, PeerStateId, error::peer::Recoverable as _,
        peer_message,
    },
    node::{
        FatalErrorTx,
        error::net_task::{self as error, Error},
        mainchain_task::{self, MainchainTaskHandle},
        supervise,
    },
    payloads::{NameData, NodeLevel, PayloadStore},
    state::{self, State},
    types::{
        BitNameSeqId, BmmResult, Body, Header, Tip,
        authorization::BatchVerificationContext,
        name::{NameOp, PlainName, name_hash},
        net::{PeerAddress, ResolvedPeerAddress},
        nonempty::NonEmpty,
        proto::mainchain::{self, Event as MainchainBlockEvent},
    },
    util::{ErrorChain, join_set},
};

#[cfg(feature = "zmq")]
#[derive(Debug)]
pub(super) struct ZmqPubHandler {
    pub(super) tx: mpsc::UnboundedSender<zeromq::ZmqMessage>,
    _handle: JoinHandle<()>,
}

#[cfg(feature = "zmq")]
impl ZmqPubHandler {
    // run the handler, obtaining a sender sink and the handler task
    pub async fn new(
        socket_addr: SocketAddr,
    ) -> Result<Self, zeromq::ZmqError> {
        use futures::TryFutureExt as _;
        use zeromq::Socket as _;
        let (tx, rx) = mpsc::unbounded::<zeromq::ZmqMessage>();
        let zmq_pub_addr = format!("tcp://{socket_addr}");
        let mut zmq_pub = zeromq::PubSocket::new();
        let _zmq_endpoint = zmq_pub.bind(&zmq_pub_addr).await?;
        let handle = tokio::task::spawn({
            rx.map(Ok)
                .forward(futures::sink::unfold(
                    zmq_pub,
                    |mut zmq_pub, zmq_msg| async {
                        zeromq::SocketSend::send(&mut zmq_pub, zmq_msg).await?;
                        Ok(zmq_pub)
                    },
                ))
                .unwrap_or_else(|err: zeromq::ZmqError| {
                    tracing::error!("{:#}", ErrorChain::new(&err));
                })
        });
        Ok(Self {
            tx,
            _handle: handle,
        })
    }
}

/// Reconnect delays for one peer address, so that a connection that keeps
/// failing is retried less and less often instead of every 10s forever.
#[derive(Debug, Default)]
struct ReconnectBackoff {
    /// Reconnects in a row that did not stay up for [`Self::STABLE`]
    failures: u32,
    /// When the last reconnect was scheduled to happen
    last_dial: Option<Instant>,
}

impl ReconnectBackoff {
    const BASE: Duration = Duration::from_secs(10);
    const MAX: Duration = Duration::from_secs(10 * 60);
    /// A connection that stayed up at least this long resets the backoff
    const STABLE: Duration = Duration::from_secs(5 * 60);

    /// Delay before the next reconnect: [`Self::BASE`], doubled for each
    /// failure in a row, capped at [`Self::MAX`], plus up to 25% jitter so
    /// that two peers do not keep retrying in step.
    fn next_delay<R>(&mut self, now: Instant, mut rng: R) -> Duration
    where
        R: rand::CryptoRng,
    {
        if self.last_dial.is_none_or(|last_dial| {
            now.saturating_duration_since(last_dial) >= Self::STABLE
        }) {
            self.failures = 0;
        }
        let factor = 1u32.checked_shl(self.failures).unwrap_or(u32::MAX);
        let delay = Self::BASE.saturating_mul(factor).min(Self::MAX);
        let jitter = rng.random_range(0f64..=0.25);
        let delay = delay.mul_f64(1.0 + jitter);
        self.failures = self.failures.saturating_add(1);
        self.last_dial = Some(now + delay);
        delay
    }
}

#[allow(clippy::too_many_arguments)]
fn connect_tip_(
    rwtxn: &mut RwTxn<'_>,
    archive: &Archive,
    batch_verification_ctxt: &BatchVerificationContext,
    mempool: &MemPool,
    payloads: &PayloadStore,
    state: &State,
    header: &Header,
    body: &Body,
    two_way_peg_data: &mainchain::TwoWayPegData,
) -> Result<(), Error> {
    let block_hash = header.hash();
    let prev_main_height =
        archive.get_main_height(rwtxn, header.prev_main_hash)?;
    // 2WPD events are connected BEFORE the block's transactions, so
    // that txs can spend eg. recreated unsuccessful-withdrawal outputs.
    let () = state.connect_two_way_peg_data(rwtxn, two_way_peg_data)?;
    if tracing::enabled!(tracing::Level::DEBUG) {
        let height = state.try_get_height(rwtxn)?;
        let () = state.apply_block(
            rwtxn,
            batch_verification_ctxt,
            header,
            prev_main_height,
            body,
        )?;
        tracing::debug!(?height, %block_hash, "connected body")
    } else {
        let () = state.apply_block(
            rwtxn,
            batch_verification_ctxt,
            header,
            prev_main_height,
            body,
        )?;
    }
    // TODO: are these needed?
    {
        let () = archive.put_header(rwtxn, header)?;
        let () = archive.put_body(rwtxn, block_hash, body)?;
    }
    for transaction in &body.transactions {
        let () = mempool.delete(rwtxn, transaction.txid())?;
    }
    recheck_name_ops(rwtxn, mempool, state, prev_main_height)?;
    let changed = changed_names(rwtxn, state)?;
    refresh_payloads(rwtxn, payloads, state, changed, prev_main_height)?;
    // The only names that appear as plaintext in blocks
    for transaction in &body.transactions {
        if let Some(NameOp::AssignIcann { plain_name, .. }) =
            transaction.name_op()
            && let Some(row) = state
                .names()
                .view(rwtxn)
                .row_by_name(&name_hash(plain_name))?
        {
            let data = NameData {
                id: row.id,
                name: PlainName::new(plain_name).ok(),
                first: None,
                second: None,
            };
            payloads.add(rwtxn, &row, None, &data, prev_main_height)?;
        }
    }
    payloads.prune_cache(rwtxn, prev_main_height)?;
    Ok(())
}

/// Names that changed in the last block
fn changed_names(
    rotxn: &sneed::RoTxn<'_>,
    state: &State,
) -> Result<Vec<BitNameSeqId>, Error> {
    let Some(height) = state.try_get_height(rotxn)? else {
        return Ok(Vec::new());
    };
    Ok(state
        .names()
        .changed_ids(rotxn, height)?
        .unwrap_or_default())
}

/// Bring tables 2 and 3 up to date with table 1
fn refresh_payloads(
    rwtxn: &mut RwTxn<'_>,
    payloads: &PayloadStore,
    state: &State,
    changed: Vec<BitNameSeqId>,
    main_height: u32,
) -> Result<(), Error> {
    for id in changed {
        // A row is missing after its registration was undone
        if let Some(row) = state.names().view(rwtxn).row(id)? {
            payloads.refresh(rwtxn, &row, main_height)?;
        }
    }
    Ok(())
}

/// Drop waiting transactions that depend on BitNames and became invalid,
/// because a name's status or keys changed
fn recheck_name_ops(
    rwtxn: &mut RwTxn<'_>,
    mempool: &MemPool,
    state: &State,
    main_height: u32,
) -> Result<(), Error> {
    let mut invalid = Vec::new();
    for tx in mempool.take_all(rwtxn)? {
        if tx.transaction.name_op().is_none()
            && tx.transaction.approvals.is_empty()
        {
            continue;
        }
        // Signatures were checked when the transaction was added
        if let Err(err) = state.begin_block(rwtxn, main_height)?.apply(&tx) {
            let txid = tx.transaction.txid();
            tracing::debug!(%txid, "dropping a waiting transaction: {err}");
            invalid.push(txid);
        }
    }
    for txid in invalid {
        mempool.delete(rwtxn, txid)?;
    }
    Ok(())
}

pub(in crate::node) fn disconnect_tip_(
    rwtxn: &mut RwTxn<'_>,
    archive: &Archive,
    mempool: &MemPool,
    payloads: &PayloadStore,
    state: &State,
) -> Result<(), Error> {
    let tip_block_hash =
        state.try_get_tip(rwtxn)?.ok_or(state::Error::NoTip)?;
    let tip_header = archive.get_header(rwtxn, tip_block_hash)?;
    let tip_body = archive.get_body(rwtxn, tip_block_hash)?;
    // The tip connected the mainchain events after its parent's
    // `prev_main_hash`, up to and including its own, so disconnect those.
    let two_way_peg_data = {
        let parent_prev_main_hash = tip_header
            .prev_side_hash
            .map(|parent| archive.get_header(rwtxn, parent))
            .transpose()?
            .map(|header| header.prev_main_hash);
        let block_infos: Vec<_> = archive
            .main_ancestors(rwtxn, tip_header.prev_main_hash)
            .take_while(|ancestor| {
                Ok(Some(ancestor) != parent_prev_main_hash.as_ref())
            })
            .filter_map(|ancestor| {
                let block_info =
                    archive.get_main_block_info(rwtxn, &ancestor)?;
                if block_info.events.is_empty() {
                    Ok(None)
                } else {
                    let height = archive.get_main_height(rwtxn, ancestor)?;
                    let block_info = mainchain::two_way_peg_data::BlockInfo {
                        height,
                        inner: block_info,
                    };
                    Ok(Some((ancestor, block_info)))
                }
            })
            .collect()?;
        mainchain::TwoWayPegData {
            block_info: block_infos.into_iter().rev().collect(),
        }
    };
    let changed = changed_names(rwtxn, state)?;
    let main_height =
        archive.get_main_height(rwtxn, tip_header.prev_main_hash)?;
    let () = state.disconnect_withdrawal_bundle_creation(rwtxn)?;
    let () = state.disconnect_tip_body(rwtxn, &tip_header, &tip_body)?;
    let () = state.disconnect_two_way_peg_data(rwtxn, &two_way_peg_data)?;
    let () = state.disconnect_tip_header(rwtxn, &tip_header)?;
    refresh_payloads(rwtxn, payloads, state, changed, main_height)?;
    for transaction in tip_body.authorized_transactions().iter().rev() {
        match mempool.put(rwtxn, transaction) {
            Ok(()) => (),
            // Another transaction took its place in the meantime
            Err(
                err @ (mempool::Error::NameOpWaiting { .. }
                | mempool::Error::UtxoDoubleSpent),
            ) => {
                tracing::debug!(
                    txid = %transaction.transaction.txid(),
                    "not returning a transaction to the mempool: {err}"
                );
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Re-org to the specified tip, if it is better than the current tip.
/// The new tip block and all ancestor blocks must exist in the node's archive.
/// A result of `Ok(true)` indicates a successful re-org.
/// A result of `Ok(false)` indicates that no re-org was attempted.
// a state error means a peer sent an invalid block; it must not be fatal
#[allow(clippy::too_many_arguments)]
fn reorg_to_tip<ThreadLocalStorage>(
    env: &sneed::Env<ThreadLocalStorage>,
    archive: &Archive,
    batch_verification_ctxt: &BatchVerificationContext,
    mempool: &MemPool,
    payloads: &PayloadStore,
    state: &State,
    #[cfg(feature = "zmq")] zmq_pub_handler: &ZmqPubHandler,
    new_tip: Tip,
) -> Result<bool, Error> {
    let mut rwtxn = env.write_txn().map_err(EnvError::from)?;
    let tip_height = state.try_get_height(&rwtxn)?;
    let tip = state
        .try_get_tip(&rwtxn)?
        .map(|tip_hash| {
            let bmm_verification =
                archive.get_best_main_verification(&rwtxn, tip_hash)?;
            Ok::<_, Error>(Tip {
                block_hash: tip_hash,
                main_block_hash: bmm_verification,
            })
        })
        .transpose()?;
    if let Some(tip) = tip {
        // check that new tip is better than current tip
        if archive.better_tip(&rwtxn, tip, new_tip)? != Some(new_tip) {
            tracing::debug!(
                ?tip,
                ?new_tip,
                "New tip is not better than current tip"
            );
            return Ok(false);
        }
    }
    let common_ancestor = if let Some(tip) = tip {
        archive.last_common_ancestor(
            &rwtxn,
            tip.block_hash,
            new_tip.block_hash,
        )?
    } else {
        None
    };
    // Check that all necessary bodies exist before disconnecting tip
    let blocks_to_apply: NonEmpty<(Header, Body)> = {
        let header = archive.get_header(&rwtxn, new_tip.block_hash)?;
        let body = archive.get_body(&rwtxn, new_tip.block_hash)?;
        let ancestors = if let Some(prev_side_hash) = header.prev_side_hash {
            archive
                .ancestors(&rwtxn, prev_side_hash)
                .take_while(|block_hash| {
                    Ok(common_ancestor.is_none_or(|common_ancestor| {
                        *block_hash != common_ancestor
                    }))
                })
                .map(|block_hash| {
                    let header = archive.get_header(&rwtxn, block_hash)?;
                    let body = archive.get_body(&rwtxn, block_hash)?;
                    Ok((header, body))
                })
                .collect()?
        } else {
            Vec::new()
        };
        NonEmpty {
            head: (header, body),
            tail: ancestors,
        }
    };
    // Disconnect tip until common ancestor is reached
    let mut common_ancestor_height = None;
    if let Some(tip_height) = tip_height {
        if let Some(common_ancestor) = common_ancestor {
            common_ancestor_height =
                Some(archive.get_height(&rwtxn, common_ancestor)?);
        }
        tracing::debug!(
            ?tip,
            ?tip_height,
            ?common_ancestor,
            ?common_ancestor_height,
            "Disconnecting tip until common ancestor is reached"
        );
        let disconnects =
            if let Some(common_ancestor_height) = common_ancestor_height {
                tip_height - common_ancestor_height
            } else {
                tip_height + 1
            };
        for _ in 0..disconnects {
            let () =
                disconnect_tip_(&mut rwtxn, archive, mempool, payloads, state)?;
        }
    }
    {
        let tip_hash = state.try_get_tip(&rwtxn)?;
        assert_eq!(tip_hash, common_ancestor);
    }
    let mut two_way_peg_data_batch: Vec<_> = {
        let common_ancestor_header =
            if let Some(common_ancestor) = common_ancestor {
                Some(archive.get_header(&rwtxn, common_ancestor)?)
            } else {
                None
            };
        let common_ancestor_prev_main_hash =
            common_ancestor_header.map(|header| header.prev_main_hash);
        archive
            .main_ancestors(&rwtxn, blocks_to_apply.head.0.prev_main_hash)
            .take_while(|ancestor| {
                Ok(Some(ancestor) != common_ancestor_prev_main_hash.as_ref())
            })
            .map(|ancestor| {
                let height = archive.get_main_height(&rwtxn, ancestor)?;
                let block_info =
                    archive.get_main_block_info(&rwtxn, &ancestor)?;
                let block_info = mainchain::two_way_peg_data::BlockInfo {
                    height,
                    inner: block_info,
                };
                Ok((ancestor, block_info))
            })
            .collect()?
    };
    // Apply blocks until new tip is reached
    for (header, body) in blocks_to_apply.iter().rev() {
        let two_way_peg_data = {
            let mut two_way_peg_data = mainchain::TwoWayPegData::default();
            'fill_2wpd: while let Some((block_hash, block_info)) =
                two_way_peg_data_batch.pop()
            {
                two_way_peg_data.block_info.replace(block_hash, block_info);
                if block_hash == header.prev_main_hash {
                    break 'fill_2wpd;
                }
            }
            two_way_peg_data
        };
        let () = match connect_tip_(
            &mut rwtxn,
            archive,
            batch_verification_ctxt,
            mempool,
            payloads,
            state,
            header,
            body,
            &two_way_peg_data,
        ) {
            Ok(()) => (),
            Err(err) => {
                if !err.is_fatal() {
                    // The stored body for this block failed validation (e.g. a peer
                    // supplied a body whose contents do not match the header's merkle
                    // root). Abort the reorg and discard the invalid body from the
                    // archive so that the block is reported missing again and the real
                    // body is re-requested, instead of the archive staying poisoned.
                    drop(rwtxn);
                    let mut rwtxn = env.write_txn()?;
                    let () =
                        archive.delete_body(&mut rwtxn, header.hash(), body)?;
                    rwtxn.commit()?;
                }
                return Err(err);
            }
        };
        let new_tip_hash = state.try_get_tip(&rwtxn)?.unwrap();
        let bmm_verification =
            archive.get_best_main_verification(&rwtxn, new_tip_hash)?;
        let new_tip = Tip {
            block_hash: new_tip_hash,
            main_block_hash: bmm_verification,
        };
        if let Some(tip) = tip
            && archive.better_tip(&rwtxn, tip, new_tip)? != Some(new_tip)
        {
            continue;
        }
        rwtxn.commit().map_err(RwTxnError::from)?;
        tracing::info!("synced to tip: {}", new_tip.block_hash);
        rwtxn = env.write_txn().map_err(EnvError::from)?;
    }
    let tip = state.try_get_tip(&rwtxn)?;
    assert_eq!(tip, Some(new_tip.block_hash));
    rwtxn.commit().map_err(RwTxnError::from)?;
    tracing::info!("synced to tip: {}", new_tip.block_hash);
    #[cfg(feature = "zmq")]
    {
        for (idx, (header, _body)) in
            blocks_to_apply.into_iter().rev().enumerate()
        {
            let block_hash = header.hash();
            let height =
                common_ancestor_height.map(|h| h + 1).unwrap_or(0) + idx as u32;
            let mut zmq_msg = zeromq::ZmqMessage::from("hashblock");
            zmq_msg.push_back(bytes::Bytes::copy_from_slice(&block_hash.0));
            zmq_msg.push_back(bytes::Bytes::copy_from_slice(
                &height.to_le_bytes(),
            ));
            zmq_pub_handler.tx.unbounded_send(zmq_msg).unwrap();
        }
    }
    Ok(true)
}

#[derive(Clone)]
struct NetTaskContext {
    env: sneed::Env<heed::WithoutTls>,
    archive: Archive,
    mainchain_task: MainchainTaskHandle,
    mempool: MemPool,
    net: Net,
    state: State,
    #[cfg(feature = "zmq")]
    zmq_pub_handler: Arc<ZmqPubHandler>,
}

/// Message indicating a tip that is ready to reorg to, with the address of the
/// peer connection that caused the request, if it originated from a peer.
/// If the request originates from this node, then the socket address is
/// None.
/// An optional oneshot sender can be used receive the result of attempting
/// to reorg to the new tip, on the corresponding oneshot receiver.
type NewTipReadyMessage =
    (Tip, Option<SocketAddr>, Option<oneshot::Sender<bool>>);

/// Asked of the net task by this node
#[derive(Debug)]
pub(super) enum PayloadRequest {
    /// Tell peers about a name
    Announce(NameData),
    /// Ask peers about a name
    Fetch(BitNameSeqId),
    /// Ask peers about everything that this node is missing
    Rescan,
}

/// What to ask a peer about plaintext names and payloads
struct PeerNameSync {
    level: NodeLevel,
    /// Ask about missing names from this ID on. `None` when all were asked.
    cursor: Option<BitNameSeqId>,
    /// Names to ask about first
    queue: BTreeSet<BitNameSeqId>,
    in_flight: bool,
}

/// Asks peers about names, one batch at a time for each peer
#[derive(Default)]
struct NameSync {
    peers: HashMap<SocketAddr, PeerNameSync>,
    /// Makes requests unique
    sequence: u64,
}

impl NameSync {
    fn set_level(&mut self, addr: SocketAddr, level: NodeLevel) {
        self.peers.insert(
            addr,
            PeerNameSync {
                level,
                cursor: Some(BitNameSeqId::FIRST),
                queue: BTreeSet::new(),
                in_flight: false,
            },
        );
    }

    fn rescan(&mut self) {
        for peer in self.peers.values_mut() {
            peer.cursor = Some(BitNameSeqId::FIRST);
        }
    }

    fn queue(&mut self, ids: &BTreeSet<BitNameSeqId>) {
        for peer in self.peers.values_mut() {
            // Names after the cursor are asked about anyway
            peer.queue.extend(
                ids.iter()
                    .copied()
                    .filter(|id| peer.cursor.is_none_or(|cursor| *id < cursor)),
            );
        }
    }

    fn response_received(&mut self, addr: SocketAddr) {
        if let Some(peer) = self.peers.get_mut(&addr) {
            peer.in_flight = false;
        }
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    /// Send the next requests
    fn poll(&mut self, ctxt: &NetTaskContext) -> Result<(), Error> {
        const MAX_IDS: usize = peer_message::GetNameDataRequest::MAX_IDS;
        let payloads = &ctxt.net.payloads;
        let newly_missing = payloads.take_newly_missing();
        if !newly_missing.is_empty() {
            self.queue(&newly_missing);
        }
        if self.peers.values().all(|peer| {
            peer.in_flight || (peer.queue.is_empty() && peer.cursor.is_none())
        }) {
            return Ok(());
        }
        let rotxn = ctxt.env.read_txn().map_err(EnvError::from)?;
        let level = payloads.level(&rotxn)?;
        for (addr, peer) in &mut self.peers {
            if peer.in_flight {
                continue;
            }
            if peer.level < NodeLevel::Names || level < NodeLevel::Names {
                peer.queue.clear();
                peer.cursor = None;
                continue;
            }
            let mut ids = Vec::new();
            while ids.len() < MAX_IDS
                && let Some(id) = peer.queue.pop_first()
            {
                if payloads.is_missing(&rotxn, id)? {
                    ids.push(id);
                }
            }
            if ids.is_empty()
                && let Some(cursor) = peer.cursor
            {
                ids = payloads.missing_from(&rotxn, cursor, MAX_IDS)?;
                peer.cursor = ids.last().map(|last| last.next());
            }
            if ids.is_empty() {
                continue;
            }
            self.sequence += 1;
            let request: PeerRequest = peer_message::GetNameDataRequest {
                ids,
                second: level >= NodeLevel::SecondPayloads
                    && peer.level >= NodeLevel::SecondPayloads,
                sequence: self.sequence,
            }
            .into();
            peer.in_flight =
                ctxt.net.push_internal_message(request.into(), *addr);
        }
        Ok(())
    }
}

struct NetTask {
    ctxt: NetTaskContext,
    payload_request_rx: UnboundedReceiver<PayloadRequest>,
    /// Receive a request to forward to the mainchain task, with the address of
    /// the peer connection that caused the request, and the peer state ID of
    /// the request
    forward_mainchain_task_request_rx:
        UnboundedReceiver<(mainchain_task::Request, SocketAddr, PeerStateId)>,
    /// Push a request to forward to the mainchain task, with the address of
    /// the peer connection that caused the request, and the peer state ID of
    /// the request
    forward_mainchain_task_request_tx:
        UnboundedSender<(mainchain_task::Request, SocketAddr, PeerStateId)>,
    mainchain_task_event_rx: UnboundedReceiver<mainchain_task::Event>,
    /// Receive a tip that is ready to reorg to, with the address of the peer
    /// connection that caused the request, if it originated from a peer.
    /// If the request originates from this node, then the socket address is
    /// None.
    /// An optional oneshot sender can be used receive the result of attempting
    /// to reorg to the new tip, on the corresponding oneshot receiver.
    new_tip_ready_rx: UnboundedReceiver<NewTipReadyMessage>,
    /// Push a tip that is ready to reorg to, with the address of the peer
    /// connection that caused the request, if it originated from a peer.
    /// If the request originates from this node, then the socket address is
    /// None.
    /// An optional oneshot sender can be used receive the result of attempting
    /// to reorg to the new tip, on the corresponding oneshot receiver.
    new_tip_ready_tx: UnboundedSender<NewTipReadyMessage>,
    peer_info_rx: PeerInfoRx,
    rng: ChaCha20Rng,
}

impl NetTask {
    /// Store plaintext names and payloads from a peer. Returns those that were
    /// new.
    fn store_name_data(
        ctxt: &NetTaskContext,
        requested: bool,
        data: Vec<NameData>,
    ) -> Result<Vec<NameData>, Error> {
        let mut rwtxn = ctxt.env.write_txn().map_err(EnvError::from)?;
        let main_height = ctxt
            .archive
            .side_tips()
            .get_mainchain_tip(&rwtxn)
            .map_err(archive::Error::from)?
            .tip_info
            .map_or(0, |info| info.height);
        let level = ctxt.net.payloads.level(&rwtxn)?;
        // A node that only keeps table 1 can still ask for a single payload
        if level < NodeLevel::Names && !requested {
            return Ok(Vec::new());
        }
        let mut res = Vec::new();
        for mut data in data {
            if level < NodeLevel::SecondPayloads && !requested {
                data.second = None;
            }
            let Some(row) = ctxt.state.names().view(&rwtxn).row(data.id)?
            else {
                continue;
            };
            let waiting_hash =
                ctxt.mempool.waiting_payload_hash(&rwtxn, data.id)?;
            if ctxt.net.payloads.add(
                &mut rwtxn,
                &row,
                waiting_hash,
                &data,
                main_height,
            )? {
                res.push(data);
            }
        }
        rwtxn.commit().map_err(RwTxnError::from)?;
        Ok(res)
    }

    fn handle_payload_request(
        ctxt: &NetTaskContext,
        name_sync: &mut NameSync,
        request: PayloadRequest,
    ) {
        let request: PeerRequest = match request {
            PayloadRequest::Announce(data) => {
                peer_message::PushNameDataRequest {
                    data,
                    sequence: name_sync.next_sequence(),
                }
                .into()
            }
            PayloadRequest::Fetch(id) => peer_message::GetNameDataRequest {
                ids: vec![id],
                second: true,
                sequence: name_sync.next_sequence(),
            }
            .into(),
            PayloadRequest::Rescan => return name_sync.rescan(),
        };
        ctxt.net.push_request(&HashSet::new(), &request);
    }

    fn handle_response(
        ctxt: &NetTaskContext,
        // Attempt to switch to a descendant tip once a body has been
        // stored, if all other ancestor bodies are available.
        // Each descendant tip maps to the peers that sent that tip.
        descendant_tips: &mut HashMap<
            crate::types::BlockHash,
            HashMap<Tip, HashSet<SocketAddr>>,
        >,
        new_tip_ready_tx: &UnboundedSender<NewTipReadyMessage>,
        addr: SocketAddr,
        resp: PeerResponse,
        req: PeerRequest,
    ) -> Result<(), Error> {
        tracing::debug!(?req, ?resp, "starting response handler");
        match (req, resp) {
            (
                PeerRequest::GetBlock(
                    req @ peer_message::GetBlockRequest {
                        block_hash,
                        descendant_tip: Some(descendant_tip),
                        ancestor,
                        peer_state_id: Some(peer_state_id),
                    },
                ),
                ref resp @ PeerResponse::Block(ref block),
            ) => {
                if block.header.hash() != block_hash {
                    // Invalid response
                    tracing::warn!(
                        %addr,
                        ?req,
                        ?resp,
                        "Invalid response from peer; unexpected block hash"
                    );
                    let () = ctxt.net.remove_active_peer(addr);
                    return Ok::<_, Error>(());
                }
                {
                    let mut rwtxn =
                        ctxt.env.write_txn().map_err(EnvError::from)?;
                    let () = ctxt.archive.put_body(
                        &mut rwtxn,
                        block_hash,
                        &block.body,
                    )?;
                    rwtxn.commit().map_err(RwTxnError::from)?;
                }
                // Notify the peer connection if all requested block bodies are
                // now available
                {
                    let rotxn = ctxt.env.read_txn().map_err(EnvError::from)?;
                    let ancestor_height = if let Some(ancestor) = ancestor {
                        Some(ctxt.archive.get_height(&rotxn, ancestor)?)
                    } else {
                        None
                    };
                    let earliest_missing_body = ctxt
                        .archive
                        .iter_missing_bodies(
                            &rotxn,
                            block_hash,
                            ancestor_height.map_or(0, |height| height + 1),
                        )
                        .next()?;
                    if let Some(earliest_missing_body) = earliest_missing_body {
                        descendant_tips
                            .entry(earliest_missing_body)
                            .or_default()
                            .entry(descendant_tip)
                            .or_default()
                            .insert(addr);
                    } else {
                        let message = PeerConnectionMessage::BodiesAvailable(
                            peer_state_id,
                        );
                        let _: bool =
                            ctxt.net.push_internal_message(message, addr);
                    }
                }
                // Check if any new tips can be applied,
                // and send new tip ready if so
                {
                    let rotxn = ctxt.env.read_txn().map_err(EnvError::from)?;
                    let tip = ctxt
                        .state
                        .try_get_tip(&rotxn)?
                        .map(|tip_hash| {
                            let bmm_verification = ctxt
                                .archive
                                .get_best_main_verification(&rotxn, tip_hash)?;
                            Ok::<_, Error>(Tip {
                                block_hash: tip_hash,
                                main_block_hash: bmm_verification,
                            })
                        })
                        .transpose()?;
                    // Find the BMM verification that is an ancestor of
                    // `main_descendant_tip`
                    let main_block_hash = ctxt
                        .archive
                        .get_bmm_results(&rotxn, block_hash)?
                        .into_iter()
                        .map(Result::<_, Error>::Ok)
                        .transpose_into_fallible()
                        .find_map(|(main_block_hash, bmm_result)| {
                            match bmm_result {
                                BmmResult::Failed => Ok(None),
                                BmmResult::Verified => {
                                    if ctxt.archive.is_main_descendant(
                                        &rotxn,
                                        main_block_hash,
                                        descendant_tip.main_block_hash,
                                    )? {
                                        Ok(Some(main_block_hash))
                                    } else {
                                        Ok(None)
                                    }
                                }
                            }
                        })?
                        .unwrap();
                    let block_tip = Tip {
                        block_hash,
                        main_block_hash,
                    };

                    if block.header.prev_side_hash
                        == tip.map(|tip| tip.block_hash)
                    {
                        tracing::trace!(
                            ?block_tip,
                            origin = %addr,
                            "sending new tip ready"
                        );
                        let () = new_tip_ready_tx
                            .unbounded_send((block_tip, Some(addr), None))
                            .map_err(|err| {
                                Error::SendNewTipReady(err.into_send_error())
                            })?;
                    }
                    let Some(block_descendant_tips) =
                        descendant_tips.remove(&block_hash)
                    else {
                        return Ok(());
                    };
                    for (descendant_tip, sources) in block_descendant_tips {
                        let common_ancestor_height = if let Some(tip) = tip
                            && let Some(common_ancestor) =
                                ctxt.archive.last_common_ancestor(
                                    &rotxn,
                                    descendant_tip.block_hash,
                                    tip.block_hash,
                                )? {
                            Some(
                                ctxt.archive
                                    .get_height(&rotxn, common_ancestor)?,
                            )
                        } else {
                            None
                        };
                        let earliest_missing_body = ctxt
                            .archive
                            .iter_missing_bodies(
                                &rotxn,
                                descendant_tip.block_hash,
                                common_ancestor_height
                                    .map_or(0, |height| height + 1),
                            )
                            .next()?;
                        // If a better tip is ready, send a notification
                        'better_tip: {
                            let next_tip = if let Some(earliest_missing_body) =
                                earliest_missing_body
                            {
                                descendant_tips
                                    .entry(earliest_missing_body)
                                    .or_default()
                                    .entry(descendant_tip)
                                    .or_default()
                                    .extend(sources.iter().cloned());

                                // Parent of the earlist missing body
                                ctxt.archive
                                    .get_header(&rotxn, earliest_missing_body)?
                                    .prev_side_hash
                                    .map(|tip_hash| {
                                        let bmm_verification = ctxt
                                            .archive
                                            .get_best_main_verification(
                                                &rotxn, tip_hash,
                                            )?;
                                        Ok::<_, Error>(Tip {
                                            block_hash: tip_hash,
                                            main_block_hash: bmm_verification,
                                        })
                                    })
                                    .transpose()?
                            } else {
                                Some(descendant_tip)
                            };
                            let Some(next_tip) = next_tip else {
                                break 'better_tip;
                            };
                            if let Some(tip) = tip
                                && ctxt
                                    .archive
                                    .better_tip(&rotxn, tip, next_tip)?
                                    != Some(next_tip)
                            {
                                break 'better_tip;
                            } else {
                                tracing::debug!(
                                    new_tip = ?next_tip,
                                    "sending new tip ready to sources"
                                );
                                for addr in sources {
                                    tracing::trace!(%addr, new_tip = ?next_tip, "sending new tip ready");
                                    let () = new_tip_ready_tx
                                        .unbounded_send((
                                            next_tip,
                                            Some(addr),
                                            None,
                                        ))
                                        .map_err(|err| {
                                            Error::SendNewTipReady(
                                                err.into_send_error(),
                                            )
                                        })?;
                                }
                            }
                        }
                    }
                }
                Ok(())
            }
            (
                PeerRequest::GetBlock(peer_message::GetBlockRequest {
                    block_hash: req_block_hash,
                    descendant_tip: Some(_),
                    ancestor: _,
                    peer_state_id: Some(_),
                }),
                PeerResponse::NoBlock {
                    block_hash: resp_block_hash,
                },
            ) if req_block_hash == resp_block_hash => Ok(()),
            (
                PeerRequest::GetHeaders(
                    ref req @ peer_message::GetHeadersRequest {
                        ref start,
                        end,
                        height: Some(height),
                        peer_state_id: Some(peer_state_id),
                    },
                ),
                PeerResponse::Headers(headers),
            ) => {
                // check that the end header is as requested
                let Some(end_header) = headers.last() else {
                    tracing::warn!(%addr, ?req, "Invalid response from peer; missing end header");
                    let () = ctxt.net.remove_active_peer(addr);
                    return Ok(());
                };
                let end_header_hash = end_header.hash();
                if end_header_hash != end {
                    tracing::warn!(%addr, ?req, ?end_header,"Invalid response from peer; unexpected end header");
                    let () = ctxt.net.remove_active_peer(addr);
                    return Ok(());
                }
                // Must be at least one header due to previous check
                let start_hash = headers.first().unwrap().prev_side_hash;
                // check that the first header is after a start block
                if let Some(start_hash) = start_hash
                    && !start.contains(&start_hash)
                {
                    tracing::warn!(%addr, ?req, %start_hash, "Invalid response from peer; invalid start hash");
                    let () = ctxt.net.remove_active_peer(addr);
                    return Ok(());
                }
                // check that the end header height is as expected
                {
                    let rotxn = ctxt.env.read_txn().map_err(EnvError::from)?;
                    let start_height = if let Some(start_hash) = start_hash {
                        Some(ctxt.archive.get_height(&rotxn, start_hash)?)
                    } else {
                        None
                    };
                    let end_height = match start_height {
                        Some(start_height) => {
                            start_height + headers.len() as u32
                        }
                        None => headers.len() as u32 - 1,
                    };
                    if end_height != height {
                        tracing::warn!(%addr, ?req, ?start_hash, "Invalid response from peer; invalid end height");
                        let () = ctxt.net.remove_active_peer(addr);
                        return Ok(());
                    }
                }
                // check that headers are sequential based on prev_side_hash,
                // and no header builds on an invalidated block.
                {
                    let rotxn = ctxt.env.read_txn().map_err(EnvError::from)?;
                    let mut prev_side_hash = start_hash;
                    for header in &headers {
                        if header.prev_side_hash != prev_side_hash {
                            tracing::warn!(%addr, ?req, ?headers,"Invalid response from peer; non-sequential headers");
                            let () = ctxt.net.remove_active_peer(addr);
                            return Ok(());
                        }
                        if ctxt
                            .archive
                            .invalidated_block(&rotxn, &header.hash())?
                        {
                            tracing::warn!(%addr, ?req, ?headers,"Invalid response from peer; invalidated block header");
                            let () = ctxt.net.remove_active_peer(addr);
                            return Ok(());
                        }
                        prev_side_hash = Some(header.hash());
                    }
                }
                // Store new headers
                let () = tokio::task::block_in_place(|| {
                    let mut rwtxn =
                        ctxt.env.write_txn().map_err(EnvError::from)?;
                    for header in &headers {
                        let block_hash = header.hash();
                        if ctxt
                            .archive
                            .try_get_header(&rwtxn, block_hash)?
                            .is_none()
                        {
                            if let Some(parent) = header.prev_side_hash
                                && ctxt
                                    .archive
                                    .try_get_header(&rwtxn, parent)?
                                    .is_none()
                            {
                                break;
                            } else {
                                ctxt.archive.put_header(&mut rwtxn, header)?;
                            }
                        }
                    }
                    rwtxn.commit().map_err(RwTxnError::from)?;
                    Ok::<_, Error>(())
                })?;
                // Notify peer connection that headers are available
                let message = PeerConnectionMessage::Headers(peer_state_id);
                let _: bool = ctxt.net.push_internal_message(message, addr);
                Ok(())
            }
            (
                PeerRequest::GetHeaders(peer_message::GetHeadersRequest {
                    start: _,
                    end,
                    height: _,
                    peer_state_id: _,
                }),
                PeerResponse::NoHeader { block_hash },
            ) if end == block_hash => Ok(()),
            (
                PeerRequest::PushTransaction(
                    peer_message::PushTransactionRequest { transaction: _ },
                ),
                PeerResponse::TransactionAccepted(_),
            ) => Ok(()),
            (
                PeerRequest::PushTransaction(
                    peer_message::PushTransactionRequest { transaction: _ },
                ),
                PeerResponse::TransactionRejected(_),
            ) => Ok(()),
            (
                PeerRequest::GetNameData(request),
                PeerResponse::NameData(mut data),
            ) => {
                data.retain(|data| request.ids.contains(&data.id));
                let _new = Self::store_name_data(ctxt, true, data)?;
                Ok(())
            }
            (PeerRequest::PushNameData(_), PeerResponse::NameDataReceived) => {
                Ok(())
            }
            (
                req @ (PeerRequest::GetBlock { .. }
                | PeerRequest::GetHeaders { .. }
                | PeerRequest::GetNameData { .. }
                | PeerRequest::PushNameData { .. }
                | PeerRequest::PushTransaction { .. }),
                resp,
            ) => {
                // Invalid response
                tracing::warn!(%addr, ?req, ?resp,"Invalid response from peer");
                let () = ctxt.net.remove_active_peer(addr);
                Ok(())
            }
        }
    }

    fn handle_mainchain_block_event(
        ctxt: &NetTaskContext,
        _event: MainchainBlockEvent,
    ) -> Result<(), Error> {
        let mut rwtxn = ctxt.env.write_txn().map_err(EnvError::from)?;
        while let Some(state_tip) = ctxt.state.try_get_tip(&rwtxn)?
            && !ctxt
                .archive
                .side_tips()
                .sidechain_tips()
                .contains_key(&rwtxn, &state_tip)
                .map_err(archive::Error::from)?
        {
            let () = disconnect_tip_(
                &mut rwtxn,
                &ctxt.archive,
                &ctxt.mempool,
                &ctxt.net.payloads,
                &ctxt.state,
            )?;
        }
        let best_side_tip = ctxt
            .archive
            .side_tips()
            .best_side_tip(&rwtxn)
            .map_err(archive::Error::from)?;
        rwtxn.commit()?;
        if let Some(best_side_tip) = best_side_tip {
            let best_side_tip = Tip {
                block_hash: best_side_tip.block_hash,
                main_block_hash: best_side_tip.info.main_block_hash,
            };
            match reorg_to_tip(
                &ctxt.env,
                &ctxt.archive,
                &ctxt.net.batch_verification_ctxt,
                &ctxt.mempool,
                &ctxt.net.payloads,
                &ctxt.state,
                #[cfg(feature = "zmq")]
                &ctxt.zmq_pub_handler,
                best_side_tip,
            )
            .into_nested()?
            {
                Ok(completed_reorg) => {
                    let _: bool = completed_reorg;
                }
                Err(err) => tracing::warn!(
                    ?best_side_tip,
                    err = format!("{:#}", ErrorChain::new(&err)),
                    "rejecting invalid best side tip"
                ),
            }
        }
        Ok(())
    }

    fn handle_mainchain_task_response(
        ctxt: &NetTaskContext,
        mainchain_task_request_sources: &mut HashMap<
            mainchain_task::Request,
            HashSet<(SocketAddr, PeerStateId)>,
        >,
        response: mainchain_task::Response,
    ) -> Result<(), Error> {
        let request = (&response).into();
        match response {
            mainchain_task::Response::AncestorInfos(block_hash, res) => {
                let Some(sources) =
                    mainchain_task_request_sources.remove(&request)
                else {
                    return Ok(());
                };
                let res = res.map_err(Arc::new);
                for (addr, peer_state_id) in sources {
                    let message = match res {
                        Ok(true) => PeerConnectionMessage::MainchainAncestors(
                            peer_state_id,
                        ),
                        Ok(false) => {
                            PeerConnectionMessage::MainchainAncestorsError(
                                error::MainchainAncestors::BlockNotAvailable {
                                    block_hash,
                                },
                            )
                        }
                        Err(ref err) => {
                            PeerConnectionMessage::MainchainAncestorsError(
                                err.clone().into(),
                            )
                        }
                    };
                    let _: bool = ctxt.net.push_internal_message(message, addr);
                }
                Ok(())
            }
        }
    }

    #[inline]
    fn handle_mainchain_task_event(
        ctxt: &NetTaskContext,
        mainchain_task_request_sources: &mut HashMap<
            mainchain_task::Request,
            HashSet<(SocketAddr, PeerStateId)>,
        >,
        event: mainchain_task::Event,
    ) -> Result<(), Error> {
        match event {
            mainchain_task::Event::Block(event) => {
                Self::handle_mainchain_block_event(ctxt, event)
            }
            mainchain_task::Event::Response(resp) => {
                Self::handle_mainchain_task_response(
                    ctxt,
                    mainchain_task_request_sources,
                    resp,
                )
            }
        }
    }

    async fn run(mut self) -> Result<(), Error> {
        tracing::debug!("starting net task");
        #[derive(Debug)]
        enum MailboxItem {
            AcceptConnection(
                Result<
                    Option<SocketAddr>,
                    <net::error::AcceptConnection as Split>::Fatal,
                >,
            ),
            // Forward a mainchain task request, along with the peer that
            // caused the request, and the peer state ID of the request
            ForwardMainchainTaskRequest(
                mainchain_task::Request,
                SocketAddr,
                PeerStateId,
            ),
            MainchainTaskEvent(mainchain_task::Event),
            // Apply new tip from peer or self.
            // An optional oneshot sender can be used receive the result of
            // attempting to reorg to the new tip, on the corresponding oneshot
            // receiver.
            NewTipReady(Tip, Option<SocketAddr>, Option<oneshot::Sender<bool>>),
            PayloadRequest(PayloadRequest),
            PeerInfo(Option<(SocketAddr, Option<PeerConnectionInfo>)>),
            // Signal to reconnect to a peer
            ReconnectPeer(ResolvedPeerAddress),
        }
        let accept_connections = stream::try_unfold((), |()| {
            let env = self.ctxt.env.clone();
            let net = self.ctxt.net.clone();
            let fut = async move {
                let maybe_socket_addr =
                    net.accept_incoming(env).await.into_nested()?;
                // / Return:
                // - The value to yield (maybe_socket_addr)
                // - The rng for the next iteration
                // Wrapped in Result and Option
                Result::<_, _>::Ok(Some((maybe_socket_addr, ())))
            };
            Box::pin(fut)
        })
        .filter_map(async |item| match item {
            Ok(Ok(maybe_socket_addr)) => Some(Ok(maybe_socket_addr)),
            Ok(Err(non_fatal_err)) => {
                // type the error explicitly
                let non_fatal_err:
                    <net::error::AcceptConnection as Split>::Jfyi =
                    non_fatal_err;
                tracing::error!(
                    "Failed to accept connection: {:#}",
                    ErrorChain::new(&non_fatal_err)
                );
                None
            }
            Err(fatal_err) => Some(Err(fatal_err)),
        })
        .map(MailboxItem::AcceptConnection);
        let forward_request_stream = self
            .forward_mainchain_task_request_rx
            .map(|(request, addr, peer_state_id)| {
                MailboxItem::ForwardMainchainTaskRequest(
                    request,
                    addr,
                    peer_state_id,
                )
            });
        let mainchain_task_event_stream = self
            .mainchain_task_event_rx
            .map(MailboxItem::MainchainTaskEvent);
        let new_tip_ready_stream =
            self.new_tip_ready_rx.map(|(block_hash, addr, resp_tx)| {
                MailboxItem::NewTipReady(block_hash, addr, resp_tx)
            });
        let payload_request_stream =
            self.payload_request_rx.map(MailboxItem::PayloadRequest);
        let peer_info_stream = StreamNotifyClose::new(self.peer_info_rx)
            .map(MailboxItem::PeerInfo);
        let (reconnect_peer_spawner, reconnect_peer_rx) = join_set::new();
        let reconnect_peer_stream = reconnect_peer_rx
            .map(|addr| MailboxItem::ReconnectPeer(addr.unwrap()));
        let mut mailbox_stream = stream::select_all([
            accept_connections.boxed(),
            forward_request_stream.boxed(),
            mainchain_task_event_stream.boxed(),
            new_tip_ready_stream.boxed(),
            payload_request_stream.boxed(),
            peer_info_stream.boxed(),
            reconnect_peer_stream.boxed(),
        ]);
        // Attempt to switch to a descendant tip once a body has been
        // stored, if all other ancestor bodies are available.
        // Each descendant tip maps to the peers that sent that tip.
        let mut descendant_tips = HashMap::<
            crate::types::BlockHash,
            HashMap<Tip, HashSet<SocketAddr>>,
        >::new();
        // Map associating mainchain task requests with the peer(s) that
        // caused the request, and the request peer state ID
        let mut mainchain_task_request_sources = HashMap::<
            mainchain_task::Request,
            HashSet<(SocketAddr, PeerStateId)>,
        >::new();
        // Backoff state for peers that this node dialed
        let mut reconnect_backoff =
            HashMap::<PeerAddress, ReconnectBackoff>::new();
        let mut name_sync = NameSync::default();
        while let Some(mailbox_item) = mailbox_stream.next().await {
            tracing::trace!(?mailbox_item, "received new mailbox item");
            let poll_name_sync = !matches!(
                mailbox_item,
                MailboxItem::ReconnectPeer(_)
                    | MailboxItem::ForwardMainchainTaskRequest(..)
            );
            match mailbox_item {
                MailboxItem::AcceptConnection(res) => match res {
                    // We received a connection new incoming network connection, but no peer
                    // was added
                    Ok(None) => {
                        continue;
                    }
                    Ok(Some(addr)) => {
                        tracing::trace!(%addr, "accepted new incoming connection");
                    }
                    Err(fatal_err) => {
                        // explicitly type error
                        let fatal_err: <net::error::AcceptConnection as Split>::Fatal =
                            fatal_err;
                        tracing::error!(
                            "failed to accept connection: {:#}",
                            ErrorChain::new(&fatal_err)
                        );
                    }
                },
                MailboxItem::ForwardMainchainTaskRequest(
                    request,
                    peer,
                    peer_state_id,
                ) => {
                    mainchain_task_request_sources
                        .entry(request)
                        .or_default()
                        .insert((peer, peer_state_id));
                    let () = self
                        .ctxt
                        .mainchain_task
                        .request(request)
                        .map_err(|_| Error::SendMainchainTaskRequest)?;
                }
                MailboxItem::MainchainTaskEvent(event) => {
                    let () = Self::handle_mainchain_task_event(
                        &self.ctxt,
                        &mut mainchain_task_request_sources,
                        event,
                    )?;
                }
                MailboxItem::NewTipReady(new_tip, addr, resp_tx) => {
                    let reorg_result = task::block_in_place(|| {
                        {
                            let rotxn = self
                                .ctxt
                                .env
                                .read_txn()
                                .map_err(|err| Error::DbEnv(err.into()))?;
                            if !self
                                .ctxt
                                .archive
                                .side_tips()
                                .sidechain_tips()
                                .contains_key(&rotxn, &new_tip.block_hash)
                                .map_err(archive::Error::from)?
                            {
                                return Ok(false);
                            }
                            let side_tips_tip = self
                                .ctxt
                                .archive
                                .side_tips()
                                .get_mainchain_tip(&rotxn)
                                .map_err(archive::Error::from)?;
                            if !self.ctxt.archive.is_main_descendant(
                                &rotxn,
                                new_tip.main_block_hash,
                                side_tips_tip.block_hash(),
                            )? {
                                return Ok(false);
                            }
                        }
                        reorg_to_tip(
                            &self.ctxt.env,
                            &self.ctxt.archive,
                            &self.ctxt.net.batch_verification_ctxt,
                            &self.ctxt.mempool,
                            &self.ctxt.net.payloads,
                            &self.ctxt.state,
                            #[cfg(feature = "zmq")]
                            &self.ctxt.zmq_pub_handler,
                            new_tip,
                        )
                    })
                    .into_nested()?;
                    let reorg_applied = match reorg_result {
                        Ok(applied) => applied,
                        // an invalid block must not kill the net task; drop the
                        // peer and keep running
                        Err(err) => {
                            tracing::warn!(
                                ?new_tip,
                                ?addr,
                                err = format!("{:#}", ErrorChain::new(&err)),
                                "rejecting invalid tip from peer"
                            );
                            if let Some(addr) = addr {
                                let () = self.ctxt.net.remove_active_peer(addr);
                            }
                            false
                        }
                    };
                    if let Some(resp_tx) = resp_tx {
                        let () = resp_tx
                            .send(reorg_applied)
                            .map_err(|_| Error::SendReorgResultOneshot)?;
                    }
                }
                MailboxItem::PayloadRequest(request) => {
                    Self::handle_payload_request(
                        &self.ctxt,
                        &mut name_sync,
                        request,
                    )
                }
                MailboxItem::PeerInfo(None) => {
                    return Err(Error::PeerInfoRxClosed);
                }
                MailboxItem::PeerInfo(Some((addr, None))) => {
                    // peer connection is closed, remove it
                    tracing::warn!(%addr, "Connection to peer closed");
                    name_sync.peers.remove(&addr);
                    let () = self.ctxt.net.remove_active_peer(addr);
                }
                MailboxItem::PeerInfo(Some((addr, Some(peer_info)))) => {
                    tracing::trace!(%addr, ?peer_info, "mailbox item: received PeerInfo");
                    match peer_info {
                        PeerConnectionInfo::Error {
                            err,
                            resolved_peer_addr,
                        } => {
                            const RECONNECT_DELAY: Duration =
                                Duration::from_secs(10);
                            let err_msg =
                                format!("{:#}", ErrorChain::new(&err));
                            tracing::error!(
                                %addr,
                                err = err_msg,
                                "Peer connection error",
                            );
                            let conn_info =
                                self.ctxt.net.try_with_active_peer_connection(
                                    addr,
                                    |conn_handle| {
                                        (
                                            conn_handle
                                                .received_msg_successfully(),
                                            conn_handle.is_outbound(),
                                        )
                                    },
                                );
                            let () = self.ctxt.net.remove_active_peer(addr);
                            let Some((received_msg_successfully, outbound)) =
                                conn_info
                            else {
                                continue;
                            };
                            // Leave reconnecting to the side that dialed.
                            // The address of an inbound peer is its source
                            // address; dialing it back collides with the
                            // peer's own reconnect, and would save the
                            // address to known peers.
                            if !outbound {
                                tracing::debug!(
                                    %addr,
                                    "inbound peer disconnected, not reconnecting"
                                );
                                continue;
                            }
                            // Attempt to reconnect if a valid message was
                            // received successfully
                            if received_msg_successfully && err.may_reconnect()
                            {
                                let delay = reconnect_backoff
                                    .entry(
                                        resolved_peer_addr
                                            .as_peer_address()
                                            .to_owned(),
                                    )
                                    .or_default()
                                    .next_delay(Instant::now(), &mut self.rng);
                                tracing::info!(
                                    %addr,
                                    ?delay,
                                    "reconnecting to peer after delay"
                                );
                                reconnect_peer_spawner.spawn(async move {
                                    tokio::time::sleep(delay).await;
                                    resolved_peer_addr
                                });
                            } else if let (_, Some(resolved_peer_addr)) =
                                resolved_peer_addr.pop_first_ip_addr()
                            {
                                reconnect_peer_spawner.spawn(async move {
                                    tokio::time::sleep(RECONNECT_DELAY).await;
                                    resolved_peer_addr
                                });
                            }
                        }
                        PeerConnectionInfo::NeedMainchainAncestors {
                            main_hash,
                            peer_state_id,
                        } => {
                            let request =
                                mainchain_task::Request::AncestorInfos(
                                    main_hash,
                                );
                            let () = self
                                .forward_mainchain_task_request_tx
                                .unbounded_send((request, addr, peer_state_id))
                                .map_err(|_| {
                                    Error::ForwardMainchainTaskRequest
                                })?;
                        }
                        PeerConnectionInfo::NewTipReady(new_tip) => {
                            tracing::debug!(
                                ?new_tip,
                                %addr,
                                "mailbox item: received NewTipReady from peer, sending on channel"
                            );
                            self.new_tip_ready_tx
                                .unbounded_send((new_tip, Some(addr), None))
                                .map_err(|err| {
                                    Error::SendNewTipReady(
                                        err.into_send_error(),
                                    )
                                })?;
                        }
                        PeerConnectionInfo::NewTransaction(new_tx) => {
                            let mut rwtxn = self
                                .ctxt
                                .env
                                .write_txn()
                                .map_err(EnvError::from)?;
                            match self.ctxt.mempool.put(&mut rwtxn, &new_tx) {
                                Ok(()) => (),
                                // Several peers can send the same transaction,
                                // or transactions that conflict
                                Err(
                                    err @ (mempool::Error::NameOpWaiting {
                                        ..
                                    }
                                    | mempool::Error::UtxoDoubleSpent),
                                ) => {
                                    tracing::debug!(
                                        %addr,
                                        "ignoring transaction from peer: {err}"
                                    );
                                    continue;
                                }
                                Err(err) => return Err(err.into()),
                            }
                            rwtxn.commit().map_err(RwTxnError::from)?;
                            // broadcast
                            let () = self
                                .ctxt
                                .net
                                .push_tx(HashSet::from_iter([addr]), &new_tx);
                        }
                        PeerConnectionInfo::NewNameData(data) => {
                            let new = task::block_in_place(|| {
                                Self::store_name_data(
                                    &self.ctxt,
                                    false,
                                    vec![*data],
                                )
                            })?;
                            // Pass it on
                            for data in new {
                                let request: PeerRequest =
                                    peer_message::PushNameDataRequest {
                                        data,
                                        sequence: name_sync.next_sequence(),
                                    }
                                    .into();
                                self.ctxt.net.push_request(
                                    &HashSet::from([addr]),
                                    &request,
                                );
                            }
                        }
                        PeerConnectionInfo::PeerLevel(level) => {
                            name_sync.set_level(addr, level);
                        }
                        PeerConnectionInfo::Response(boxed) => {
                            let (resp, req) = *boxed;
                            if matches!(req, PeerRequest::GetNameData(_)) {
                                name_sync.response_received(addr);
                            }
                            tracing::trace!(
                                resp = format!("{resp:#?}"),
                                req = format!("{req:#?}"),
                                "mail box: received PeerConnectionInfo::Response"
                            );
                            let () = tokio::task::block_in_place(|| {
                                Self::handle_response(
                                    &self.ctxt,
                                    &mut descendant_tips,
                                    &self.new_tip_ready_tx,
                                    addr,
                                    resp,
                                    req,
                                )
                            })?;
                        }
                    }
                }
                MailboxItem::ReconnectPeer(resolved_peer_address) => {
                    let peer_address =
                        resolved_peer_address.as_peer_address().to_owned();
                    match self.ctxt.net.connect_peer(
                        self.ctxt.env.clone(),
                        resolved_peer_address,
                    ) {
                        Ok(()) => (),
                        Err(err) => {
                            tracing::error!(
                                %peer_address,
                                "Failed to connect to peer: {:#}",
                                ErrorChain::new(&err)
                            )
                        }
                    }
                }
            }
            if poll_name_sync {
                task::block_in_place(|| name_sync.poll(&self.ctxt))?;
            }
        }
        Ok(())
    }
}

/// Handle to the net task.
/// Task is aborted on drop.
#[derive(Clone)]
pub(super) struct NetTaskHandle {
    task: Arc<JoinHandle<()>>,
    /// Push a tip that is ready to reorg to, with the address of the peer
    /// connection that caused the request, if it originated from a peer.
    /// If the request originates from this node, then the socket address is
    /// None.
    /// An optional oneshot sender can be used receive the result of attempting
    /// to reorg to the new tip, on the corresponding oneshot receiver.
    new_tip_ready_tx: UnboundedSender<NewTipReadyMessage>,
    payload_request_tx: UnboundedSender<PayloadRequest>,
}

impl NetTaskHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn new<R>(
        runtime: &tokio::runtime::Runtime,
        env: sneed::Env<heed::WithoutTls>,
        archive: Archive,
        fatal_error_tx: FatalErrorTx,
        mainchain_task: MainchainTaskHandle,
        mainchain_task_event_rx: UnboundedReceiver<mainchain_task::Event>,
        mempool: MemPool,
        net: Net,
        peer_info_rx: PeerInfoRx,
        mut rng: R,
        state: State,
        #[cfg(feature = "zmq")] zmq_pub_handler: Arc<ZmqPubHandler>,
    ) -> Self
    where
        R: rand::CryptoRng,
    {
        let ctxt = NetTaskContext {
            env,
            archive,
            mainchain_task,
            mempool,
            net,
            state,
            #[cfg(feature = "zmq")]
            zmq_pub_handler,
        };
        let (
            forward_mainchain_task_request_tx,
            forward_mainchain_task_request_rx,
        ) = mpsc::unbounded();
        let (new_tip_ready_tx, new_tip_ready_rx) = mpsc::unbounded();
        let (payload_request_tx, payload_request_rx) = mpsc::unbounded();
        let task = NetTask {
            ctxt,
            payload_request_rx,
            forward_mainchain_task_request_tx,
            forward_mainchain_task_request_rx,
            mainchain_task_event_rx,
            new_tip_ready_tx: new_tip_ready_tx.clone(),
            new_tip_ready_rx,
            peer_info_rx,
            rng: ChaCha20Rng::from_rng(&mut rng),
        };
        let task = runtime.spawn(supervise("Net", task.run(), fatal_error_tx));
        NetTaskHandle {
            task: Arc::new(task),
            new_tip_ready_tx,
            payload_request_tx,
        }
    }

    pub fn request_payloads(&self, request: PayloadRequest) {
        if self.payload_request_tx.unbounded_send(request).is_err() {
            tracing::error!("net task stopped, payload request ignored");
        }
    }

    /// Push a tip that is ready to reorg to, and await successful application.
    /// A result of Ok(true) indicates that the tip was applied and reorged
    /// to successfully.
    /// A result of Ok(false) indicates that the tip was not reorged to.
    pub async fn new_tip_ready_confirm(
        &self,
        new_tip: Tip,
    ) -> Result<bool, Error> {
        tracing::debug!(?new_tip, "sending new tip ready confirm");
        let (oneshot_tx, oneshot_rx) = oneshot::channel();
        let () = self
            .new_tip_ready_tx
            .unbounded_send((new_tip, None, Some(oneshot_tx)))
            .map_err(|err| Error::SendNewTipReady(err.into_send_error()))?;
        oneshot_rx.await.map_err(Error::ReceiveReorgResultOneshot)
    }
}

impl Drop for NetTaskHandle {
    // If only one reference exists (ie. within self), abort the net task.
    fn drop(&mut self) {
        // use `Arc::get_mut` since `Arc::into_inner` requires ownership of the
        // Arc, and cloning would increase the reference count
        if let Some(task) = Arc::get_mut(&mut self.task) {
            tracing::debug!("dropping net task handle, aborting task");
            task.abort()
        }
    }
}

#[cfg(test)]
mod test {
    use error_fatality::Fatality as _;

    use crate::{node::net_task::Error, state};

    // a peer's invalid block (value out > value in) must not be fatal
    #[test]
    fn invalid_peer_block_is_not_fatal() {
        let err = Error::State(Box::new(state::Error::NotEnoughFees));
        assert!(!err.is_fatal());
    }

    // local infrastructure errors stay fatal
    #[test]
    fn infrastructure_error_is_fatal() {
        assert!(Error::PeerInfoRxClosed.is_fatal());
    }
}
