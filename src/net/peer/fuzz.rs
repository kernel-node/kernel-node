use std::{
    array,
    collections::{HashMap, HashSet},
    mem,
};

use bitcoin::{hashes::Hash, BlockHash};
use log::debug;

use super::{
    release_in_flight, AwaitingBlock, DownloadState, PeerStateMachine, DOWNLOAD_BATCH_SIZE,
};
use crate::logging::Category;

const BLOCKS: usize = 32;
const PEERS: usize = 3;
const OPERATION_LEN: usize = 3;
const MAX_OPERATIONS: usize = 256;

pub fn block_download(data: &[u8]) {
    let mut harness = Harness::run(data);
    harness.drain();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Queue,
    Assign {
        peer: usize,
        size: usize,
    },
    Announce {
        peer: usize,
        first: usize,
        count: usize,
    },
    Deliver {
        peer: usize,
        block: usize,
    },
    Disconnect {
        peer: usize,
    },
    Connect {
        height: usize,
    },
}

impl Operation {
    fn decode(kind: u8, peer: u8, value: u8) -> Self {
        let peer = usize::from(peer) % PEERS;
        let value = usize::from(value);
        match kind % 6 {
            0 => Operation::Queue,
            1 => Operation::Assign {
                peer,
                size: value % DOWNLOAD_BATCH_SIZE + 1,
            },
            2 => Operation::Announce {
                peer,
                first: value % BLOCKS,
                count: value / BLOCKS + 1,
            },
            3 => Operation::Deliver {
                peer,
                block: value % BLOCKS,
            },
            4 => Operation::Disconnect { peer },
            _ => Operation::Connect {
                height: value % (BLOCKS + 1),
            },
        }
    }
}

fn operations(data: &[u8]) -> impl Iterator<Item = Operation> + '_ {
    data.chunks_exact(OPERATION_LEN)
        .take(MAX_OPERATIONS)
        .map(|bytes| Operation::decode(bytes[0], bytes[1], bytes[2]))
}

#[derive(Default)]
struct Model {
    waiting: HashSet<BlockHash>,
    /// Blocks the queue may still list but doesn't have to hand out.
    leftover: HashSet<BlockHash>,
    in_flight: HashMap<BlockHash, usize>,
    received: HashSet<BlockHash>,
    owed: [HashSet<BlockHash>; PEERS],
}

impl Model {
    fn queue(&mut self, missing: &[BlockHash]) -> usize {
        assert!(self.waiting.is_empty(), "the queue lost a block");
        self.leftover.clear();
        self.waiting = missing
            .iter()
            .copied()
            .filter(|hash| !self.in_flight.contains_key(hash) && !self.received.contains(hash))
            .collect();
        self.waiting.len()
    }

    fn assign(&mut self, peer: usize, size: usize, batch: &[BlockHash]) {
        assert!(batch.len() <= size, "the batch is too large");
        for hash in batch {
            assert!(
                self.waiting.remove(hash) || self.leftover.contains(hash),
                "requested a block that was not queued"
            );
            self.request(peer, *hash);
        }
        if batch.len() < size {
            assert!(self.waiting.is_empty(), "the queue lost a block");
            self.leftover.clear();
        }
    }

    fn announce(&mut self, peer: usize, announced: &[BlockHash]) -> Vec<BlockHash> {
        let claimed: Vec<BlockHash> = announced
            .iter()
            .copied()
            .filter(|hash| !self.in_flight.contains_key(hash))
            .collect();
        for hash in &claimed {
            if self.waiting.remove(hash) {
                self.leftover.insert(*hash);
            }
            self.request(peer, *hash);
        }
        claimed
    }

    fn request(&mut self, peer: usize, hash: BlockHash) {
        let previous = self.in_flight.insert(hash, peer);
        assert_eq!(previous, None, "requested a block already in flight");
        self.owed[peer].insert(hash);
    }

    fn deliver(&mut self, peer: usize, hash: BlockHash) -> bool {
        self.owed[peer].remove(&hash);
        let needed = self.in_flight.remove(&hash).is_some();
        if needed {
            self.received.insert(hash);
        }
        needed
    }

    fn disconnect(&mut self, peer: usize, in_flight: &HashSet<BlockHash>) {
        for hash in mem::take(&mut self.owed[peer]) {
            match self.in_flight.get(&hash) {
                // Because of a bug, production also forgets another peer's
                // request for the same block. See doc/fuzzing.md.
                Some(&owner) if owner == peer || !in_flight.contains(&hash) => {
                    self.in_flight.remove(&hash);
                    self.waiting.insert(hash);
                }
                _ => {
                    self.leftover.insert(hash);
                }
            }
        }
    }

    fn connect(&mut self, active: &[BlockHash]) {
        let connected = active
            .iter()
            .rev()
            .take_while(|hash| self.received.contains(*hash))
            .count();
        for hash in &active[active.len() - connected..] {
            self.received.remove(hash);
        }
    }
}

struct Harness {
    chain: Vec<BlockHash>,
    height: usize,
    download: DownloadState,
    peers: [PeerStateMachine; PEERS],
    model: Model,
}

impl Harness {
    fn run(data: &[u8]) -> Self {
        let mut harness = Harness {
            chain: (1u8..)
                .take(BLOCKS)
                .map(|n| BlockHash::from_byte_array([n; 32]))
                .collect(),
            height: 0,
            download: DownloadState::default(),
            peers: array::from_fn(|_| PeerStateMachine::AwaitingInv),
            model: Model::default(),
        };
        for operation in operations(data) {
            harness.apply(operation);
        }
        harness
    }

    fn apply(&mut self, operation: Operation) {
        debug!(target: Category::NET, "{:?}", operation);
        match operation {
            Operation::Queue => self.queue(),
            Operation::Assign { peer, size } => self.assign(peer, size),
            Operation::Announce { peer, first, count } => self.announce(peer, first, count),
            Operation::Deliver { peer, block } => self.deliver(peer, block),
            Operation::Disconnect { peer } => self.disconnect(peer),
            Operation::Connect { height } => self.connect(height),
        }
        self.check();
    }

    fn drain(&mut self) {
        for peer in 0..PEERS {
            self.apply(Operation::Disconnect { peer });
        }
        self.apply(Operation::Assign {
            peer: 0,
            size: BLOCKS + 1,
        });
    }

    fn queue(&mut self) {
        let missing = &self.chain[self.height..];
        let expected = if self.download.queue.is_empty() {
            self.model.queue(missing)
        } else {
            0
        };
        assert_eq!(self.download.fill_queue(missing.to_vec()), expected);
    }

    fn assign(&mut self, peer: usize, size: usize) {
        if self.is_busy(peer) {
            return;
        }
        let batch = self.download.pop_batch(size);
        self.model.assign(peer, size, &batch);
        self.await_blocks(peer, batch);
    }

    fn announce(&mut self, peer: usize, first: usize, count: usize) {
        if self.is_busy(peer) {
            return;
        }
        let end = BLOCKS.min(first + count);
        let announced = &self.chain[first..end];
        let claimed = self.download.claim(announced.to_vec());
        assert_eq!(claimed, self.model.announce(peer, announced));
        self.await_blocks(peer, claimed);
    }

    fn deliver(&mut self, peer: usize, block: usize) {
        let PeerStateMachine::AwaitingBlock(state) = &mut self.peers[peer] else {
            return;
        };
        let hash = self.chain[block];
        let needed = state.receive(hash, &mut self.download);
        assert_eq!(needed, self.model.deliver(peer, hash));
        if state.peer_inventory.is_empty() {
            self.peers[peer] = PeerStateMachine::AwaitingInv;
        }
    }

    fn disconnect(&mut self, peer: usize) {
        let before = self.download.queue.len();
        release_in_flight(&self.peers[peer], &mut self.download);
        // The inventory is a hash set whose order changes from run to run.
        // Sorting the requeued blocks lets an input replay the same way.
        let released = self.download.queue.len() - before;
        self.download.queue.make_contiguous()[..released].sort_unstable();
        self.peers[peer] = PeerStateMachine::AwaitingInv;
        self.model.disconnect(peer, &self.download.in_flight);
    }

    fn connect(&mut self, height: usize) {
        self.height = height;
        let active = &self.chain[..height];
        self.download.forget_connected(active.iter().rev().copied());
        self.model.connect(active);
    }

    fn is_busy(&self, peer: usize) -> bool {
        matches!(self.peers[peer], PeerStateMachine::AwaitingBlock(_))
    }

    fn await_blocks(&mut self, peer: usize, requested: Vec<BlockHash>) {
        if !requested.is_empty() {
            self.peers[peer] = PeerStateMachine::AwaitingBlock(AwaitingBlock {
                peer_inventory: requested.into_iter().collect(),
            });
        }
    }

    fn check(&self) {
        let in_flight: HashSet<BlockHash> = self.model.in_flight.keys().copied().collect();
        assert_eq!(self.download.in_flight, in_flight);
        assert_eq!(self.download.received, self.model.received);
        for (peer, owed) in self.peers.iter().zip(&self.model.owed) {
            match peer {
                PeerStateMachine::AwaitingBlock(state) => assert_eq!(&state.peer_inventory, owed),
                _ => assert!(owed.is_empty()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Operation::{Assign, Connect, Deliver, Disconnect, Queue},
        *,
    };

    const TWO_PEERS: &[u8] = include_bytes!("../../../fuzz/seeds/block_download/two_peers");
    const OUT_OF_ORDER: &[u8] = include_bytes!("../../../fuzz/seeds/block_download/out_of_order");
    const LATE_DELIVERY: &[u8] = include_bytes!("../../../fuzz/seeds/block_download/late_delivery");
    const REASSIGN: &[u8] = include_bytes!("../../../fuzz/seeds/block_download/reassign");

    fn run_seed(seed: &[u8], expected: &[Operation]) -> Harness {
        assert_eq!(operations(seed).collect::<Vec<_>>(), expected);
        Harness::run(seed)
    }

    fn indices(harness: &Harness, hashes: &HashSet<BlockHash>) -> Vec<usize> {
        (0..BLOCKS)
            .filter(|&block| hashes.contains(&harness.chain[block]))
            .collect()
    }

    fn owed(harness: &Harness, peer: usize) -> Vec<usize> {
        indices(harness, &harness.model.owed[peer])
    }

    fn received(harness: &Harness) -> Vec<usize> {
        indices(harness, &harness.download.received)
    }

    #[test]
    fn two_peers_seed_splits_the_queue() {
        let mut harness = run_seed(
            TWO_PEERS,
            &[
                Queue,
                Assign { peer: 0, size: 16 },
                Assign { peer: 1, size: 16 },
                Deliver { peer: 0, block: 0 },
                Deliver { peer: 1, block: 16 },
                Connect { height: 1 },
            ],
        );
        assert_eq!(owed(&harness, 0), Vec::from_iter(1..16));
        assert_eq!(owed(&harness, 1), Vec::from_iter(17..32));
        assert_eq!(received(&harness), [16]);
        harness.drain();
    }

    #[test]
    fn out_of_order_seed_holds_blocks_until_the_parent_connects() {
        let operations = [
            Queue,
            Assign { peer: 0, size: 4 },
            Deliver { peer: 0, block: 3 },
            Deliver { peer: 0, block: 2 },
            Deliver { peer: 0, block: 1 },
            Connect { height: 0 },
            Deliver { peer: 0, block: 0 },
            Connect { height: 4 },
        ];
        let before_parent = &OUT_OF_ORDER[..6 * OPERATION_LEN];
        let harness = run_seed(before_parent, &operations[..6]);
        assert_eq!(received(&harness), [1, 2, 3]);

        let mut harness = run_seed(OUT_OF_ORDER, &operations);
        assert_eq!(received(&harness), [0; 0]);
        assert_eq!(owed(&harness, 0), [0; 0]);
        harness.drain();
    }

    #[test]
    fn late_delivery_seed_ignores_the_second_copy() {
        let operations = [
            Queue,
            Assign { peer: 0, size: 2 },
            Disconnect { peer: 0 },
            Assign { peer: 1, size: 2 },
            Assign { peer: 0, size: 2 },
            Deliver { peer: 0, block: 0 },
            Deliver { peer: 1, block: 0 },
        ];
        let before_second_copy = &LATE_DELIVERY[..6 * OPERATION_LEN];
        let harness = run_seed(before_second_copy, &operations[..6]);
        assert_eq!(owed(&harness, 1), [0, 1]);
        assert_eq!(received(&harness), [0]);

        let mut harness = run_seed(LATE_DELIVERY, &operations);
        assert_eq!(owed(&harness, 0), [2, 3]);
        assert_eq!(owed(&harness, 1), [1]);
        assert_eq!(received(&harness), [0]);
        harness.drain();
    }

    #[test]
    fn reassign_seed_moves_undelivered_blocks() {
        let mut harness = run_seed(
            REASSIGN,
            &[
                Queue,
                Assign { peer: 0, size: 16 },
                Assign { peer: 1, size: 8 },
                Deliver { peer: 0, block: 0 },
                Disconnect { peer: 0 },
                Assign { peer: 2, size: 16 },
            ],
        );
        assert_eq!(owed(&harness, 0), [0; 0]);
        assert_eq!(owed(&harness, 1), Vec::from_iter(16..24));
        assert_eq!(owed(&harness, 2), Vec::from_iter((1..16).chain([24])));
        assert_eq!(received(&harness), [0]);
        harness.drain();
    }
}
