# TimeLockMerkleDropH02 (TLMD02)

Hour 02 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
**"Hour 02 — Shepard Ascending: Twelve Semitones Without a Ceiling"**.

A single standalone contract, `src/TimeLockMerkleDropH02.sol`. It is a non-token, time-locked Merkle
claim vault: during one fixed 24-hour window, a caller who presents a node of the committed Merkle
tree records a claim for an index. A claim moves no value. It sets a bit, stores who claimed, with
which leaf and when, and emits an event.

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
  `bytecode_hash = "none"`. Runtime size 2.4 kB.
- The launch platform deploys the contract from the built bytecode through its factory. This
  repository contains no deploy script, no `launch.json`, no keys, and broadcasts nothing.

### Compiler

The brief asks for a Solidity 0.8.24 contract. The source is written for it: `pragma solidity ^0.8.24`,
and it builds and passes this test suite unchanged under solc 0.8.24. `foundry.toml` pins **0.8.26**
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
| `DROP_HOUR()`, `UNLOCK_AT()`, `EXPIRES_AT()`, `MERKLE_ROOT()`, `OWNER()` | the constants                                 |

`claim(uint256 index, bytes32 leaf, bytes32[] calldata proof)` checks, in this order:

1. `block.timestamp < UNLOCK_AT` reverts `NotYetUnlocked()`
2. `block.timestamp >= EXPIRES_AT` reverts `DropExpired()`
3. the index is already claimed: reverts `AlreadyClaimed()`
4. `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` is false: reverts `InvalidProof()`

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

## Assumptions

- The Merkle tree behind `MERKLE_ROOT` is built with OpenZeppelin's convention (a parent is the
  keccak256 of its two children in sorted order), as produced by `@openzeppelin/merkle-tree` or
  `merkletreejs` with `sortPairs`. `leaf` is passed exactly as it sits in the tree; the contract does
  not hash it again.
- `index` is any `uint256`. The contract does not know how many leaves the tree has and sets no upper
  bound.
- The claimant recorded is `msg.sender`. There is no claiming on behalf of someone else.
- The two timestamps and the root are final. A mistake in any of them is fixed only by deploying
  another contract.
- Choices the brief left open, made here: the contract accepts plain ETH (`receive()`); a sweep with
  nothing to sweep reverts instead of emitting a zero-amount event; the sweep refuses the zero address
  and the contract's own address; timestamps are exposed as `uint256`.

## Security notes

Read these before relying on a claim record. They follow from the interface the brief specifies and
are pinned by tests (`test_property_*`) so that the behaviour is explicit.

1. **A claim is not an authorisation.** The caller supplies the leaf as a ready-made hash, so the
   contract proves only that `leaf` is a node of the committed tree. It does not tie the leaf to
   `index` or to `msg.sender`:
   - a valid `(leaf, proof)` can be presented for any unclaimed index, and again for another index;
   - anyone who sees a `(leaf, proof)`, in a pending transaction or after it is mined, can present
     it from their own address, including for an index someone else expected to claim, who then
     gets `AlreadyClaimed`;
   - every inner node of the tree verifies with the upper part of a proof, and `MERKLE_ROOT` itself
     verifies with an empty proof. Both are public the moment the root or any proof is.

   Because the contract holds nothing for claimants, none of this moves value. It does mean that
   whatever reads the records must decide what counts: derive each leaf from data that commits to the
   index and the intended claimant (for example `keccak256(bytes.concat(keccak256(abi.encode(index, claimant))))`),
   recompute it off chain from the `DropClaimed` event, and ignore records whose leaf does not match
   their own `index` and `claimant`. Binding them on chain needs the contract to compute the leaf
   itself, which is a different `claim` signature from the one requested.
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
| Requester / tree publisher  | Keep the tree behind `MERKLE_ROOT`; give each claimant their `index`, `leaf` and `proof` before `UNLOCK_AT`; build leaves as in note 1; read records with that rule. |
| Claimant                    | Call `claim` between 2026-12-30T19:00:00Z and 2026-12-31T18:59:59Z. `isWindowOpen()` and `verifyLeaf` can be checked first for free. |
| `OWNER`                     | Optional: after 2026-12-31T19:00:00Z call `sweepAfterExpiry(to)` if the contract holds ETH. Nothing else. |

Timing: the contract deploys at any time, but claims only work inside the window, so it has to be
live before 2026-12-30T19:00:00Z for claimants to have the full 24 hours. Deployed after
`EXPIRES_AT`, it would accept no claim at all.

### After launch

There is nothing to configure: the contract has no setters and no unset values. The only
post-launch action is the optional sweep above.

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
  `EXPIRES_AT`, duplicates, random proofs (fuzz), ETH handling, and `sweepAfterExpiry`: owner only,
  only from `EXPIRES_AT`, recipient checks, a rejecting recipient, repeated sweeps and a reentrancy
  attempt from the owner's own address. It also repeats the launch floor's runtime check (size, no
  reachable `DELEGATECALL`, `CALLCODE` or `SELFDESTRUCT`).
- `test/TimeLockMerkleDropH02.Claims.t.sol`: real multi-level proofs. The leaves behind the
  production root are not in this repository, so these tests run the production runtime bytecode
  with one change, the 32-byte root replaced by the root of a seven-leaf test tree, and assert that
  nothing else differs. They cover the same four window boundaries with `vm.warp`, every revert and
  the order of the checks, tampered, truncated and padded proofs, the bitmap's storage packing, the
  event, and fuzz over index, time, leaf and caller.
- `test/TimeLockMerkleDropH02.Invariant.t.sol`: a handler moves the clock across the window while
  claiming, depositing and sweeping; each call's outcome is predicted from the brief's rules first.
  Invariants: records match the model and never change, ETH is conserved, no sweep before expiry.

Not covered: the production tree itself (no leaves here, so the only production-root claim tested is
the root with an empty proof), and behaviour on a live network.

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
