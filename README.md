# TimeLockMerkleDropH02 (TLMD02)

Hour 02 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
**"Hour 02 — Shepard Ascending: Twelve Semitones Without a Ceiling"**.

A single standalone contract, `src/TimeLockMerkleDropH02.sol`. It is a non-token, time-locked Merkle
claim vault: during one fixed 24-hour window, the account a leaf of the committed Merkle tree was
built for records its claim of that leaf's index. A claim moves no value. It sets a bit, stores who
claimed, with which leaf and when, and emits an event.

- no token, `totalSupply()` is always 0, nothing is minted
- no fees, no protocol token
- not pausable, not upgradeable, no proxy, no `delegatecall`, no `selfdestruct`
- no admin power except sweeping the contract's own ETH balance after the window has closed

## Deployment parameters

Everything is a compile-time constant. The constructor takes **no arguments**, reads no timestamp and
calls no other contract, so it cannot revert on `block.timestamp` or on an empty chain.

| Constant      | Value                                                                | Meaning                                              |
| ------------- | -------------------------------------------------------------------- | ---------------------------------------------------- |
| contract name | `TimeLockMerkleDropH02`                                              | 21 characters                                        |
| `symbol()`    | `TLMD02`                                                             | identifier only, the contract is not a token         |
| `DROP_HOUR`   | `2`                                                                  | hour 02 of 24                                        |
| `UNLOCK_AT`   | `1798657200`                                                         | 2026-12-30T19:00:00Z, first second a claim succeeds  |
| `EXPIRES_AT`  | `1798743600`                                                         | 2026-12-31T19:00:00Z, first second a claim fails     |
| window        | `86400` seconds                                                      | exactly 24 hours, `[UNLOCK_AT, EXPIRES_AT)`          |
| `MERKLE_ROOT` | `0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923` | root the proofs are checked against                  |
| `OWNER`       | `0x293a101C65A367263141E0F354f1c6fCD190CEf3`                         | the launch owner, may sweep ETH after expiry         |

- Chain: Sepolia, chain id 11155111.
- Constructor arguments: none. Deployment sends no ETH (the constructor is not payable).
- Build settings (`foundry.toml`): solc 0.8.26, EVM version cancun, optimizer on with 200 runs,
  `bytecode_hash = "none"`. Runtime size 2.9 kB.
- The launch platform deploys the contract from the built bytecode through its factory. This
  repository contains no deploy script, no `launch.json`, no keys, and broadcasts nothing.

### Compiler

The brief asks for a Solidity 0.8.24 contract. The source is written for it: `pragma solidity ^0.8.24`,
and it uses no language feature newer than 0.8.24. The first delivery was also built and tested under
solc 0.8.24; this revision was built and tested with the pinned 0.8.26 only, because 0.8.24 is not
installed on the machine that made it. `foundry.toml` pins **0.8.26**
because the launch platform's protected deployment checks are compiled in this same project and are
written for exactly 0.8.26; a 0.8.24 pin would stop them from compiling. To build with 0.8.24, change
the one `solc` line.

### Owner

The brief fixes "zero constructor arguments", and the launch factory, not the owner, is `msg.sender`
at deployment. The owner is therefore the constant `OWNER`, the owner address the launch names. It is
exposed as `OWNER()` and `owner()`. It cannot be transferred or renounced: there is no function for it.

## Interface

Views

| Function                                               | Returns                                                         |
| ------------------------------------------------------ | --------------------------------------------------------------- |
| `symbol()`                                             | `"TLMD02"`                                                      |
| `totalSupply()`                                        | `0`                                                             |
| `owner()`                                              | `OWNER`                                                         |
| `isWindowOpen()`                                       | `block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT`  |
| `isClaimed(uint256 index)`                             | whether the index's bit is set                                  |
| `claimRecord(uint256 index)`                           | `(address claimant, bytes32 leaf, uint64 claimedAt)`, zeros if unclaimed |
| `verifyLeaf(bytes32 leaf, bytes32[] calldata proof)`   | `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`                  |
| `isBoundLeaf(bytes32 leaf, uint256 index, address claimant)` | whether `leaf` is a leaf of exactly this index and account ("Leaf encoding") |
| `DROP_HOUR()`, `UNLOCK_AT()`, `EXPIRES_AT()`, `MERKLE_ROOT()`, `OWNER()` | the constants                                 |

`claim(uint256 index, bytes32 leaf, bytes32[] calldata proof)` checks, in this order:

1. `block.timestamp < UNLOCK_AT` reverts `NotYetUnlocked()`
2. `block.timestamp >= EXPIRES_AT` reverts `DropExpired()`
3. the index is already claimed: reverts `AlreadyClaimed()`
4. `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` is false: reverts `InvalidProof()`;
   `isBoundLeaf(leaf, index, msg.sender)` is false: reverts `InvalidProof()` too

and then sets the index's bit in a packed bitmap (256 indexes per storage word), stores
`msg.sender`, the leaf and `uint64(block.timestamp)`, and emits

```solidity
event DropClaimed(uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt);
```

`claim` is not payable, makes no external call and transfers nothing.

`sweepAfterExpiry(address payable to)` sends the contract's whole ETH balance to `to`. It is
`nonReentrant` (OpenZeppelin `ReentrancyGuard`) and checks, in this order: `NotOwner()` unless the
caller is `OWNER`; `NotExpired()` while `block.timestamp < EXPIRES_AT`; `InvalidRecipient()` if `to`
is the zero address or the contract itself; `NothingToSweep()` if the balance is zero; `SweepFailed()`
if the recipient rejects the ETH (the balance then stays and the owner can sweep to another address).
It emits `SweptAfterExpiry(address indexed to, uint256 amount)` and can be called again if ETH arrives
later.

`receive()` accepts plain ETH transfers and emits `EthReceived(address indexed from, uint256 amount)`.
This is the "optional native ETH balance" of the brief. Nothing pays it out to claimants.

## Leaf encoding

A claim is accepted only from the account its leaf was built for, and only for that leaf's index.
`claim` takes the leaf as a ready-made hash, as the brief specifies, and checks two things about it:

1. it is in the tree: `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`;
2. it is a leaf of this claim's own data: `isBoundLeaf(leaf, index, msg.sender)`.

Without the second check anyone could record any index: OpenZeppelin's verification returns the leaf
unchanged for an empty proof, so `claim(i, MERKLE_ROOT, [])` "verified" for every `i` from any address,
and a `(leaf, proof)` copied from someone else's pending transaction did too. The index's own claimant
then got `AlreadyClaimed` for the rest of the window. Both are refused now, as are inner nodes of the
tree and one account's leaf used for another index.

`isBoundLeaf(leaf, index, claimant)` is true when `leaf` is one of these eight hashes, and for nothing
else:

```solidity
keccak256(P)                              // single hash
keccak256(bytes.concat(keccak256(P)))     // double hash
// with P one of
abi.encode(index, claimant)        abi.encode(claimant, index)
abi.encodePacked(index, claimant)  abi.encodePacked(claimant, index)
```

where `index` is a `uint256` and `claimant` an `address`. The double hash of
`abi.encode(index, claimant)` is the standard leaf of OpenZeppelin's merkle-tree library:

```js
import { StandardMerkleTree } from "@openzeppelin/merkle-tree";
const tree = StandardMerkleTree.of([[0n, "0xClaimant0…"], [1n, "0xClaimant1…"]], ["uint256", "address"]);
// tree.root must equal MERKLE_ROOT; for entry i: leaf = tree.leafHash(values[i]), proof = tree.getProof(i)
```

### The decision behind it

- **What was open.** The brief gives `MERKLE_ROOT` but not the leaves behind it or how they are
  encoded, and they are not in this repository. An independent review showed that the contract as
  first delivered let anyone record any index (above). Closing that needs the contract to recompute
  the leaf from `index` and `msg.sender`, and therefore to know the encoding. The requester was asked
  for it and no answer is available to this work.
- **What was chosen.** The contract does not fix one encoding. It accepts every standard way of
  hashing the pair `(index, claimant)`: both field orders, ABI-encoded or packed, hashed once or
  twice. Each of the eight commits to both values, so whichever one the tree uses, a leaf is usable
  only by its own account for its own index.
- **Why.** A single guessed encoding on a contract that cannot be changed would make every real claim
  revert if the guess were wrong. An owner-set encoding would add an admin power the brief rules out
  ("no global admin beyond post-expiry `sweepAfterExpiry`") and would leave the drop dead until the
  owner acted, two days before the window opens. Accepting all eight needs no setting, no admin and
  no storage, and keeps the brief's `claim` signature, errors, check order, event and views.
- **What it does not cover.** A tree whose leaves are not a hash of exactly `(index, claimant)`:
  leaves that carry further data (an amount, a salt, the hour), or that do not commit to the claimant
  at all. No claim can succeed against such a tree, and none could be made safe with this `claim`
  signature. **Check before launch** (see "Operational responsibilities"): if the tree behind
  `MERKLE_ROOT` is not in one of the eight forms, rebuild it in one of them and launch a contract
  with the new root instead of this one.
- **A limit of accepting both field orders.** The two orders hash the same bytes for two different
  pairs only when the second pair's address is made of the first pair's index bytes: its low 20
  bytes, or for the packed forms its high 20 bytes. For indexes that are counters (0, 1, 2, …)
  those are the addresses `0x…00` to `0x…N`, which are the zero address, precompiles and addresses
  nobody holds a key for, so the case cannot occur. It could only matter for a tree whose index
  values are themselves account addresses: do not build one. The test
  `test_property_fieldOrdersCoincideOnlyForAnAddressEqualToAnIndex` pins the exact condition.

## Assumptions

- The Merkle tree behind `MERKLE_ROOT` is built with OpenZeppelin's convention (a parent is the
  keccak256 of its two children in sorted order), as produced by `@openzeppelin/merkle-tree` or
  `merkletreejs` with `sortPairs`. `leaf` is passed exactly as it sits in the tree; the contract does
  not hash it again.
- Every leaf is one of the eight hashes of its `(index, claimant)` listed under "Leaf encoding", each
  index appears in one leaf, and index values are not account addresses.
- `index` is any `uint256`. The contract does not know how many leaves the tree has and sets no upper
  bound; an index is claimable only if the tree holds a leaf for it.
- The claimant recorded is `msg.sender`, and it is always the account the leaf was built for. There is
  no claiming on behalf of someone else: a claimant that is a contract must make the call itself.
- The two timestamps and the root are final. A mistake in any of them is fixed only by deploying
  another contract.
- Choices the brief left open, made here: the contract accepts plain ETH (`receive()`); a sweep with
  nothing to sweep reverts instead of emitting a zero-amount event; the sweep refuses the zero address
  and the contract's own address; timestamps are exposed as `uint256`.

## Security notes

Read these before relying on a claim record.

1. **What a claim record proves.** A record `(index, claimant, leaf)` exists only if `leaf` is in the
   committed tree and is a hash of exactly that `index` and that `claimant`, and the claimant sent the
   transaction. The public root, an inner node, a leaf or proof copied from another account's
   transaction, or a leaf used for another index record nothing (`InvalidProof`), so nobody can take
   an index ahead of the account it belongs to. Seeing a pending claim gives a front-runner nothing
   to send. What the contract cannot check is the tree itself: who is in it, and that each index
   appears once, is whatever the publisher committed to in `MERKLE_ROOT`.
   `verifyLeaf` is membership only, as the brief defines it: it is true for inner nodes and for the
   root with an empty proof. Use it together with `isBoundLeaf`, never alone, to predict a claim.
2. **Timestamps.** A block proposer can shift `block.timestamp` by a few seconds. The edges of the
   24-hour window move by as much; nothing else depends on time.
3. **ETH sent to the contract is the owner's after expiry.** It is locked until `EXPIRES_AT` and can
   then go wherever `OWNER` chooses. Do not send ETH expecting claimants to receive it. ERC-20 tokens
   or NFTs sent to the contract cannot be recovered: there is no function for them.
4. **The owner is fixed.** If control of `OWNER` is lost, ETH in the contract stays there. Claims are
   unaffected: the owner has no power over them.
5. **No audit.** Passing tests are not a security review. Slither was not available for this work
   and was not run; an independent review should come before a mainnet use of this design.

## Operational responsibilities

| Who                         | What                                                                                   |
| --------------------------- | -------------------------------------------------------------------------------------- |
| Launch platform (deployer)  | Deploy the built bytecode with no arguments and no value on Sepolia, and verify the source on the explorer with the settings above. |
| Requester / tree publisher  | **Before launch:** confirm that the tree behind `MERKLE_ROOT` uses one of the eight leaf forms ("Leaf encoding"): for one real entry, `isBoundLeaf(leaf, index, claimant)` and `verifyLeaf(leaf, proof)` must both be true (both are `pure`/constant views; they can be run with `forge test` on this repository or by `eth_call` on any deployment). If not, do not launch this root. Then keep the tree and give each claimant their `index`, `leaf` and `proof` before `UNLOCK_AT`. |
| Claimant                    | Call `claim(index, leaf, proof)` from the account the leaf was built for, between 2026-12-30T19:00:00Z and 2026-12-31T18:59:59Z. `isWindowOpen()`, `verifyLeaf` and `isBoundLeaf` can be checked first for free. |
| `OWNER`                     | Optional: after 2026-12-31T19:00:00Z call `sweepAfterExpiry(to)` if the contract holds ETH. Nothing else. |

Timing: the contract deploys at any time, but claims only work inside the window, so it has to be
live before 2026-12-30T19:00:00Z for claimants to have the full 24 hours. Deployed after
`EXPIRES_AT`, it would accept no claim at all.

### After launch

There is nothing to configure: the contract has no setters and no unset values. The leaf encoding
is not a setting either: the contract accepts all eight forms from the first block ("Leaf encoding").
The only post-launch action is the optional sweep above.

## Tests

```sh
forge build
forge test
forge fmt --check
```

Tests read no environment variables, use no ffi or filesystem access and do not depend on order.

- `test/TimeLockMerkleDropH02.t.sol`: the contract exactly as deployed. Constants, `symbol`,
  `totalSupply`, owner, deployment at any timestamp (fuzz), `isWindowOpen` at each boundary and by
  fuzz, claims against the production root at `UNLOCK_AT - 1`, `UNLOCK_AT`, `EXPIRES_AT - 1` and
  `EXPIRES_AT` (inside the window the public root with an empty proof records nothing, for any index
  and caller, by fuzz too), random proofs (fuzz), ETH handling, and `sweepAfterExpiry`: owner only,
  only from `EXPIRES_AT`, recipient checks, a rejecting recipient, repeated sweeps and a reentrancy
  attempt from the owner's own address. It also repeats the launch floor's runtime check (size, no
  reachable `DELEGATECALL`, `CALLCODE` or `SELFDESTRUCT`).
- `test/TimeLockMerkleDropH02.Claims.t.sol`: real multi-level proofs. The leaves behind the
  production root are not in this repository, so these tests run the production runtime bytecode
  with one change, the 32-byte root replaced by the root of a seven-leaf test tree whose leaves are
  built for known `(index, claimant)` pairs, and assert that nothing else differs. They cover the
  same four window boundaries with `vm.warp` (revert at `UNLOCK_AT - 1`, valid claim at `UNLOCK_AT`
  and at `EXPIRES_AT - 1`, revert at `EXPIRES_AT`), duplicates, every revert and the order of the
  checks, tampered, truncated and padded proofs, the bitmap's storage packing and the event. The
  `test_binding_*` tests are the reviewed defect and its variants: the root with an empty proof, a
  copied leaf and proof, a leaf used for another index, inner nodes and sibling leaves, the lock-out
  end to end, and each of the eight leaf forms. Fuzz: any time, index, claimant and leaf form
  succeed for the leaf's own pair; any other caller and any other index revert; every node of the
  tree is refused; `isBoundLeaf` is true for its own pair only.
- `test/TimeLockMerkleDropH02.Invariant.t.sol`: a handler moves the clock across the window while
  claiming (honestly, with copied calldata, with a leaf for another index, with the public root),
  depositing and sweeping; each call's outcome is predicted from the rules first. Invariants: records
  match the model and never change, every recorded index belongs to its own claimant with its own
  leaf, ETH is conserved, no sweep before expiry.

Not covered: the production tree itself (no leaves here, so no successful claim against the
production root can be tested, and whether its leaves are in one of the eight forms is the
requester's check before launch), and behaviour on a live network.

## Layout and dependencies

```
foundry.toml                         compiler pin and settings
src/TimeLockMerkleDropH02.sol        the contract
test/                                unit, fuzz and invariant tests
test/utils/                          fixture and a test-only Merkle tree builder
lib/forge-std/                       forge-std v1.18.0 (commit 429be6ed), sources only
lib/openzeppelin-contracts/          OpenZeppelin Contracts v5.4.0 (commit c64a1edb), only the files used:
                                     MerkleProof.sol, Hashes.sol, ReentrancyGuard.sol
```

Dependencies are vendored as ordinary files, unmodified, with their licences. There are no git
submodules and nothing is fetched at build time.

## Licence

MIT for the contract and tests. Vendored libraries keep their own licences (`lib/*/LICENSE*`).
