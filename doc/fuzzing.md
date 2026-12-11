# Fuzzing

The fuzz targets are in [`fuzz/`](../fuzz), a package with its own workspace. They need the [build dependencies](./build.md), nightly Rust and cargo-fuzz 0.13.2.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz@0.13.2 --locked
```

## Running a target

Copy the seeds into the corpus, then start the target. The fuzzer adds the inputs it finds to the corpus, which git ignores.

```bash
mkdir -p fuzz/corpus/block_download
cp fuzz/seeds/block_download/* fuzz/corpus/block_download
cargo +nightly fuzz run block_download -- -max_total_time=60
```

## Replaying an input

The fuzzer saves a failing input under `fuzz/artifacts/block_download/`. Pass its path to run it alone. With `RUST_LOG=net=debug` the target prints each operation.

```bash
RUST_LOG=net=debug cargo +nightly fuzz run block_download fuzz/artifacts/block_download/crash-<hash>
```

## `block_download`

An input is a list of operations on the download state. Three peers share 32 blocks with made-up hashes. A model in [`src/net/peer/fuzz.rs`](../src/net/peer/fuzz.rs) follows along and checks after each operation that

- a block in flight is not requested from a second peer,
- a batch holds queued blocks and is no larger than asked for,
- filling the queue skips blocks that are in flight or received,
- a received block stays received until the active chain reaches it,
- dropping a peer queues the blocks it still owed and leaves other requests alone, apart from the bug below,
- no queued block is lost.

The model accepts one bug the node already has. A peer can send a block that only another peer was asked for. If the block is then requested again, dropping the peer that was asked first also forgets the new request.

The target does not cover

- the kernel, which the tests in [`tests/`](../tests) exercise on regtest,
- blocks the kernel rejects,
- sockets, messages and timeouts,
- the order in which queued blocks are requested,
- a received block requested again because the queue still lists it, which wastes a download.

### Seeds

| Seed | Scenario |
| --- | --- |
| `two_peers` | Two peers split the queue |
| `out_of_order` | Blocks arrive before their parent |
| `late_delivery` | A block arrives after it was reassigned, then arrives again |
| `reassign` | A peer drops and another takes over its blocks |

Each operation is three bytes holding the kind, the peer and a value. The kind is taken modulo 6 and the peer modulo 3. The target reads at most 256 operations and ignores any bytes left over. The unit tests next to the model decode every seed and check where it ends up.

| Kind | Operation | Value |
| --- | --- | --- |
| 0 | Queue the blocks above the active tip | Unused |
| 1 | Request a batch | Batch size minus one, modulo 16 |
| 2 | Announce blocks | `first + 32 * (count - 1)`, cut off at the last block |
| 3 | Deliver a block | Block index, modulo 32 |
| 4 | Drop the peer | Unused |
| 5 | Set the length of the active chain | Number of blocks, modulo 33 |
