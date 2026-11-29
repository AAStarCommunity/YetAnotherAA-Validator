# Changelog

All notable changes to YetAnotherAA-Validator (the DVT BLS signer node) are
documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [Unreleased]

## [1.16.0] — 2026-11-29 — rc.8 guardian PoP export, pause detector, OP Sepolia price keeper

Work merged after v1.15.0 (2026-08-29). Contracts stay non-upgradeable: a new
validator or verifier is live only after it is deployed and mounted.

### Breaking / operator-visible changes

- **Keeper signing key.** `committee-keeper.mjs` and
  `apply-verifier-rotation.mjs` take **`KEEPER_PRIVATE_KEY` only** and refuse to
  run without it. A malformed key fails with "value withheld" (#443).
  `reregister-guardians.mjs` reads **no key**; `REREGISTER_OWNER_PRIVATE_KEY` is
  no longer used (#444).
- **Audit addresses at startup.** With `AUDIT_ENABLED` or
  `AUDIT_GUARDIAN_WATCH_ENABLED`, the node throws if
  `AUDIT_DVT_VALIDATOR_ADDRESS` or `AUDIT_BLS_AGGREGATOR_ADDRESS` is unset, not
  a 20-byte hex address, equal to the other, or a superseded contract (old
  DVTValidator `0x568b1486`, aggregators 4.3.0 `0x174b60bB` and 4.11.0
  `0xEaeC2F51`), including padded, zero, and bad EIP-55 values (#442, #445,
  #446). Both flags off: the addresses are not read, and startup logs **"audit
  addresses NOT checked"**. The live signing nodes run with both off.
- **No retired-validator default.** The committee keeper and proofgen resolve
  `COMMITTEE_VALIDATOR`, else the router, else they fail. They no longer fall
  back to `0x1A8Db639…` (#283).
- **Verifier arming.** `DeployOverIssueVerifier` hands off **propose → the full
  `VERIFIER_ROTATION_DELAY` (4 days) → permissionless
  `applyFraudProofVerifier()`**. The direct `setFraudProofVerifier` setter is
  not the arming path (#243). Anchored releases **≥ 4.13.0** are refused for the
  pre-r3b verifier, including when `EXPECTED_AGGREGATOR_VERSION` is set (#398).
- **`OverIssueFraudProofVerifier-3.0.0`** (#468, #469) binds SP 4.14's parent
  block hash (`blockhash(block.number - 1)`) and the OverIssue.v1 evidence rule.
  The deploy gate admits **BLSAggregator ≥ 4.14.0** only, and the script refuses
  every chain except Sepolia, OP Sepolia, and anvil. `MAX_SIGNERS` is **64**,
  matching SP `MAX_VALIDATORS`. `scripts/cc89-e2e-finish.mjs` (the 4.11
  three-argument `verify`) refuses to run. This verifier is for the release
  after rc.8.
- **DVTValidator-0.9.0 slash ABI** (#450). `queueSlashWithProof` /
  `executeWithProof` take `bytes evidence` before `bytes proof`. The armed audit
  path passes empty evidence. On 0.9.0 with no categories, slash-shaped
  proposals revert, the preflights refuse, and nothing is broadcast.
- **rc.8 re-registration sends nothing.** `--broadcast` is disabled; the script
  uses no EOA key (#444). DVT's deploy-day output is a PoP export for SP step
  A10.
- **Price keeper is one entry.** `run.sh` runs `entries/<entry>.env`. The only
  entry is **op-sepolia** (chain **11155420**, SP `0x3c73dd3c`,
  SuperPaymaster-5.5.3, `--no-paymaster`, `--hard-max-fee-gwei 2`, **0.001 ETH**
  floor). The Sepolia keeper is retired as of 2026-11-24 (#471). `install.sh`
  installs only into a paused entry and leaves both jobs disabled (#473).
  `keeperctl.sh <entry>` is status, pause, resume, restart, logs, dry-run
  (#474).
- **rc.8 pause path is the detector, not the pause job.** Detector preflight
  expects the D2 pause job **not** loaded. An understaked operator is detected
  on a **3600 s** interval and paused by a person using the `cast send` in the
  alert (#434).

### rc.8 / guardian re-registration and PoP export

- **Owner-path re-registration for a successor aggregator** (#248). A new
  `BLSAggregator` starts empty, and `popDigest` binds the PoP to
  `address(this)`, so old PoPs do not carry over. The script refuses to run
  unless it is the owner. Self-registration is not the fallback: measured
  `getEffectiveStake` for the three Sepolia guardians was 0, and that path would
  also move slots.
- **Export without an owner key** (#385). `--export-pop` runs the gates,
  simulates each call from the on-chain owner, and writes public data. The
  export includes **`registerBLSPublicKey` calldata** so the manifest executor
  does not re-encode the dry-run (#387).
- **Fork-only fraud drill** (#386). `--export-fraud-drill` writes a valid case,
  must-reject cases N1–N4, and the fork state. It holds no wallet. The export
  refuses a verifier that is not the aggregator's active one, is not bound to
  it, or uses a different domain.
- **Pre-deployment `--plan` export** (#444). Addresses come from SP's frozen
  plan. Read-only checks: both addresses empty, pin block hash, deployer nonce
  unchanged since the pin, Registry code. `DOMAIN_NAME` and `TAG_POP` come from
  `--sp-aggregator-source`. Output is SP's six-key `pop` entries plus
  `popContext`. `--expect-owner` rejects `0x0` (#460). Node-file values print as
  type and length only (`deploy/lib/redact.mjs`) (#461).
- **`aggregatorSourceVersion`** is a top-level export field: the release string
  `version()` returns in `--sp-aggregator-source` (#463). `sp-source` refuses a
  bare CR (#464).
- **Fresh deploy** (#466, #467). `--plan` accepts SP DeployLive's
  `deploylive-pop-request/1`. The output format is unchanged. Predicted
  addresses must be distinct, and `DVTValidator` must differ from the
  aggregator. `node_dev_00{1,2,3}.json` are **testnet-only** guardian keys
  (#465).
- Deploy-day order and the settings table are in `docs/rc8-deploy-day-dvt.md`
  (#437, #440). On Sepolia, rc.8 is a fresh Registry, aggregator, and
  DVTValidator, not an upgrade of the existing proxy.

### Pause detector and pause job

- **Pause job** (#432, #433). `io.aastar.dvt-pause-job` every **600 s** calls
  permissionless `pauseUnderstakedOperator` for configured understaked
  operators, from a **separate signer**. Identity at the pinned block fails
  closed (the signer is not an SP/Registry owner, pending owner, guardian,
  aggregator, role owner, role holder, or reputation source). Cumulative cap:
  **Sepolia 0.1 ETH**, **OP Mainnet (10) 0.02 ETH**. `sp-pin.json` is generated
  from SP `23e9633d`. An inflow is an alert, not a halt.
- **Read-only pause detector** (#434). Same inventory idea, every send path
  removed. The RPC client allows six read methods. `check-pause-detector.mjs`
  fails if signing, broadcast, key, or subprocess calls appear. A disagreement,
  failed read, unconfirmed identity, or reorg is **unknown**, never clear.
  Telegram alert is **PAUSE NEEDED** with the exact `cast send`.
- **Dead-man** (#435, #438, #439). A heartbeat per completed round. A separate
  **15-minute** job alerts after **2 h** of silence. The dead-man does not share
  the detector's startup failure. Each round the detector reads
  `deadman/status.json` and alerts **deadman** (missing, bad schema, stale **>
  45 min**, future, a stop, or undelivered).
- **Deploy-gate hardening** (#448, #452–#455, #457, #459). Daily second-provider
  inventory cross-check, `startBlock` bound to SP's deployment, bundle identity
  and a lockfile-exact bundle, undelivered alerts forwarded to the dead-man,
  future heads refused. The bundle refuses packages the production `npm audit`
  excepts and any `node_modules` outside its checked closure. Historical
  `OperatorConfigured` signatures and every proxy `topic0` are classified.
  Catch-up is bounded, with rate-limit backoff. `lockPort` must sit outside the
  ephemeral range. `CROSS_CHECK_MAX_LAG_BLOCKS` is chosen for Sepolia's block
  time (#448).

### Price keeper

- **Mac Mini keeper** (#384) with Telegram settings, remote status, and control.
  Startup warns when the keeper is enabled and its alerts cannot be delivered;
  the check is named **"configured"**, not "deliverable" (#377).
- **Heartbeat alert issue** (#390). Alert comments are throttled, and a full
  issue rolls over to a new one.
- **External stale watch** (#391–#394). A supervisor on the Mini alerts by
  Telegram. A changed failure set re-alerts; a shrinking set keeps the hourly
  cap. Re-alert at once only for a **newly failing** item. Item names are not
  glob-expanded. The flap trade-off is written down (#394).
- **Per-entry layout** (#471–#474). Config lives under
  `~/.config/aastar-price-keeper-<entry>/`. `entry.env`, `rpc.env`, `key.env`,
  and `telegram.env` are parsed as data. The key must be `0x` + 64 hex and sign
  as the address file. `status.mjs` reports **UNDETERMINED** when the signer is
  not that account, when the RPC head is older than **300 s** or more than **60
  s** ahead, or when a file it reads is not a regular file (#472). Resume
  preflights mode **600** secrets and rolls a failed resume back to paused
  (#474).

### Committee validator, keeper, and ops

- **Stake-aware snapshot** (#244). `snapshotEpoch(bytes32[])` must be the
  complete active set (strictly increasing, every entry holds a slot, length
  equals `activeCount`). Eligibility is decided in the keeper's snapshot
  (`hasRole(ROLE_DVT)`, effective stake, no guardian exit, bootstrap
  `!requireStake`), not in `validate()`, so validation still reads only this
  contract's storage. The validator is not upgradeable.
- **Both `snapshotEpoch` generations** (#249). Production Sepolia `0x1A8Db639`
  only has the no-argument form. After #244 the keeper could not pin it:
  `committeeActive()` true, `requiredQuorum()` the unsatisfiable sentinel,
  **zero** epochs pinned. The keeper now selects the entry point from deployed
  bytecode.
- **`eth_getLogs` fallback** (#258). Event replay stays first. When the provider
  rejects the range (Alchemy's free tier caps `eth_getLogs` at 10 blocks; the
  keeper asks for 9000), the keeper uses `activeNodeIdsSorted()`.
- **Liveness from chain state** (#288). A watchdog, on its own timer, reads
  `lastLive`, head, and `livenessWindow` and attests once `head - lastLive` has
  spent **window/3**. A cadence that cannot meet the window raises a latched
  critical alert and **keeps attesting**. The window is checked against the
  contract bounds **[100, 10000000]**. A repeat attest waits until the head
  passes the block where this process saw its own attest.
- **Committee health** (#250–#254, #259, #260, #287, #308, #309). Alert on the
  committee state that had been silent. The health workflow no longer watches
  one hard-coded address or reports OK while committee mode is off. An ad-hoc
  dispatch cannot poison the production alert namespace. The keeper process is
  supervised, not only monitored. `verify-prod-e2e` and the committee e2e drive
  the committee path.
- **Verifier rotation and heartbeat** (#261, #274, #281). A scheduled job
  applies the rotation once the delay has matured. A local launchd heartbeat
  covers this repo because Actions `schedule` fires sparsely. The public tunnel
  has its own keepalive: healthy containers are not a live tunnel (#318).

### Audit, watcher, and removals

- **Node key check** (#378). `NodeKeyConsistencyService` compares the local key,
  `node_state.publicKey`, and on-chain `registeredKeys(nodeId)`. An RPC error is
  `unknown`. `nodeId == keccak256(pubkey)` is informational and does not decide
  pass/fail. The result is an additive `keyConsistency` field on `GET /health`.
  The check does not itself produce a signature, and it does not block startup.
- **Evidence encoding kept.** M0 §3.1 `evidenceHash` vectors and Solidity parity
  moved to `scripts/evidence/` (`check:evidence`); vectors stay byte-identical
  (#405, #406). `check:sp-parity` is pinned to SP main, last to **`f2b2cd9b`**
  (BLSAggregator-4.14.2, DVTValidator-0.9.0 unchanged from the earlier pin
  `053117cc`) (#407, #449, #458).
- **Guardian-watcher publication was built and then retired in this range**
  (#396, #399–#413, #422, #425, #428, #430, #431); see _Removed_ below.
- **Kept beside the removal:** `src/modules/audit` and the A7 fork / read-back
  tools (#412, #414, #430). The fork drill for issue #441 (`--drill-case`)
  executes its cases and records the real `executeWithProof` wrapper for a
  watcher replay: **43/43** on SP `f2b2cd9b` (#469).

### Security fixes

- Keeper and re-registration key handling above (#443, #444). Audit-address
  startup refusal above (#442, #445, #446). PoP export redaction (#460, #461).
- **npm audit.** #388 took the tree from **2 critical and 5 high** to none
  (handlebars and multer overrides; ethers, `@noble/*`, and `@nestjs/core` did
  not move). **4 low and 32 moderate** remained. The `fast-uri` override moved
  **4.1.2 → 4.1.4** (#307). CI splits a **strict production** audit from a full
  audit with one dated exception, **GHSA-fc5q-39xc-vjpf** (picomatch, no fixed
  release), which fails CI by itself after **2026-12-17** (#451). The
  pause-detector bundle refuses that exception (#452).
- #310: an audit `exit 1` is no longer both "high-severity advisory" and "the
  check did not run".

### CI / dependencies

- **Foundry is pinned to 1.7.1**, not nightly (#247).
- **NestJS 11 → 12 in one commit** (#312): `@nestjs/common`, `core`,
  `platform-express`, and `swagger` to `^12.0.1`; `@nestjs/config` `^4.0.4` →
  `^12.0.0`. Split dependabot PRs #295, #297, and #301 could not install. #311
  closed the lockfile conflicts for #293, #296, and #302 (`@jest/globals`
  ^30.5.1, `@typescript-eslint/eslint-plugin` ^8.69.0 with the parser moved to
  8.69.0, `@noble/hashes` range aligned to ^2.4.0).
- **Dependabot bumps:** #196 `@types/node` 26.1.0→26.1.1; #197–#198 NestJS
  11.1.27→11.1.28 (`platform-express`, `common`); #215 `actions/setup-node` 6→7;
  #216 `@typescript-eslint/parser` 8.63.0→8.68.0; #217 `@nestjs/cli`
  11.0.23→12.0.0; #218 prettier 3.9.4→3.9.6; #219 eslint 10.6.0→10.9.1; #220
  `ws` 8.21.0→8.21.3; #292 jest 30.4.2→30.5.0; #294 uuid 14.0.1→14.0.2; #298
  axios 1.18.1→1.20.0; #299 `actions/github-script` 7→9; #300 `@noble/curves`
  2.2.0→2.4.0; #334 `prettier-plugin-solidity` 2.3.1→2.4.1; #364
  `@nestjs/platform-express` 12.0.1→12.3.3; #367 `@types/node` 26.1.1→26.6.6.

### Known limitations

- **Empty evidence on the armed slash path** (#450). The M0 §3.1 slash body is
  not what the armed path sends. On DVTValidator-0.9.0 with no categories,
  slash-shaped proposals revert and the preflight does not broadcast.
- **Verifier 3.0.0 is not the rc.8 arming verifier** (#468). The deploy script
  admits only BLSAggregator ≥ 4.14.0 and only Sepolia, OP Sepolia, and anvil.
  4.13.x has no parent-block-hash commitment (#398).
- **The CC-97 floor is still over the frozen registered pool** unless the new
  stake-aware validator from #244 is the one deployed. Committee mode off
  (`epochLength == 0`) remains an account-layer concern (#246). The 1.15.0
  limitation stands for any deployment that is still the pre-D2 contract.
- **Pause detection does not pause.** The detector has no key and no broadcast
  (#434). `CROSS_CHECK_MAX_LAG_BLOCKS` must be recomputed before another chain
  (#448).
- **picomatch GHSA-fc5q-39xc-vjpf** has no fixed release. The full-audit
  exception expires **2026-12-17**; the production audit never applies it
  (#451).
- **DisclosureRegistry and the W2 publication never ran.** Detection that
  remains is `src/modules/audit` plus the A7 tools (#430).

### Docs

Recorded, not new runtime behaviour: arming-gate measurements (#245, #255, #306,
#313), the committee-off floor (#246), onboarding staking traps (#256), the N
gate for slashing (#282), offline-penalty sketch (#284), pinned on-chain
readings (#285), the M(N) verifier threshold (#286), tunnel blast radius (#319),
handoff as of 2026-10-10 (#382), AOA-DVT-01 score-source and credit-OFF evidence
(#383), M0 guardian accountability for SP 5.5.0 with **no on-chain slash**
(#395, #421).

### Removed — guardian watcher W2\* publication and DisclosureRegistry (DSR 009967e4, 502ccd64)

The author retired the 5.5.0 guardian watcher's on-chain publication. Nothing
removed here was ever deployed or running. The last state is the tag
`archive/guardian-watcher-w2-2026-11-12` (master `8a7cda74`), from which the SDK
ports the detection logic.

- `services/guardian-watcher/` (scanner, classifier, publication journal, sinks,
  CLI), and in `deploy/guardian-watcher/` the launchd plists, the wrapper, the
  heartbeat, `fill-nonce`, `new-sender-keystore`, `rearm-hold` and the whole
  Phase D check and runbook.
- `contracts/src/disclosure/DisclosureRegistry.sol`, its deploy script, its
  three test suites and `disclosure-vectors.json`; the release-profile artifact
  step in CI.
- `scripts/disclosure/` (entry recheck, its stub chain, the A3 emission diff,
  the disclosure vectors).
- A7 rehearsal: DisclosureRegistry's ABI is no longer fetched from this
  repository. SP's schema v10 is unchanged and still requires the key, so the
  read-back carries it with every field `"n/a:not deployed"` and no address-book
  entry. A7 accepts exactly that form as verified absent, needing no ABI. Any
  other form, such as a real address, codehash, WRITER or AGGREGATOR, another
  spelling, a missing field, an address-book entry or an omitted entry, stops
  the rehearsal.

### Kept

- The M0 §3.1 evidence encoding, moved to `scripts/evidence/`. It has a new CI
  step, `check:evidence`, and its vectors are byte-identical. SP's own
  DVTValidator parity check is `check:sp-parity`.
- `src/modules/audit` (guardian-slash-watcher, the fraud-proof consumers) and
  the A7 fork and read-back tools.

## [1.15.0] — 2026-08-29 — CC-115 B1 domain-bound fraud-proof verifier + CC-97 committee floor

Two security changes landed on master today (PRs #240, #241). Both are
**source-level**: the contracts are non-upgradeable, so neither is live until a
new validator is deployed and the router re-mounted. The deployed committee
validator `0x1A8Db639…` still has **no** minimum-committee floor and still
carries the pre-4.11 fraud-proof ABI.

### Added — CC-115 B1: domain-bound 4-parameter fraud-proof verifier (#240)

- `IFraudProofVerifier` / `OverIssueFraudProofVerifier` upgraded from
  `verify(uint256,address[],bytes)` to SuperPaymaster 4.11's
  **`verify(bytes32,uint256,address[],bytes)`** (selector **`0x61077735`**).
  `domainDigest` is **recomputed and byte-compared** against the verifier's own
  `(chainid, AGGREGATOR, REGISTRY, tag)` — it is bound, not merely accepted —
  closing cross-chain / cross-aggregator / cross-Registry replay from the DVT
  side. `REGISTRY` is now an immutable constructor argument.
- Guilty-set rule tightened from `⊆ claimedSigners` to **SET-EXACT**, which SP's
  `assertSetBound` release gate requires and which closes the
  front-run-and-shrink vector (filing `(id,{A})` first burns the single-use
  `fraudProofId` and leaves B and C permanently immune). SP confirmed from the
  authoritative side that the verifier is the **only** enforcement point for
  this property.
- SP's `FraudProofVerifierConformance` fixture imported as a **byte-for-byte
  verbatim copy** (SHA-256 `220bfa18…`; only deviations are an additive
  provenance header and the pragma), and both release gates are run.

### Fixed — CC-115 B1: inner commitment layout was pre-4.11 (#240)

- `slashMessageHash` / the signers-commitment recompute used the obsolete
  encoding (empty reputation arrays, a string tag, raw chainid). Live SP
  commitments could therefore **never** verify, so genuine guardian fraud could
  never be slashed. Both now match `BLSAggregator` byte-for-byte
  (`domainSeparator() + TAG_EXECUTE_SLASH` / `+ TAG_SIGNERS_COMMITMENT`). The
  previous tests missed this because the mock reproduced the verifier's own
  format and drew its message hash from the verifier — circular; the suite is
  now de-circularised with a decisive current-layout-accepted /
  obsolete-layout-rejected pair.
- The off-chain path had the same drift: the guardian co-signer, the fraud-proof
  watcher, the filer and `cc89-cosign.mjs` all signed or verified the old hash,
  so the slash path was broken end to end. All of them now route through one
  shared source of truth, **`src/modules/audit/bls-consensus-domain.ts`**
  (mirrored for plain ESM in `scripts/lib/bls-consensus-encoding.mjs`), and a
  **cross-language golden** pins the same vector on both the TypeScript and
  Foundry sides.

### Added — CC-115 B1: fail-closed domain attestation (#240)

- The gossip quorum co-signer and the guardian slash watcher now verify on-chain
  that the locally configured domain equals `aggregator.domainSeparator()` (and
  that the Registry matches) **before** co-signing or polling; a mismatch
  refuses to arm / disables the watcher rather than mis-signing. **Armed nodes
  must set `AUDIT_REGISTRY_ADDRESS` to the aggregator's real Registry.**
- The shared commitment helper enforces canonical (strictly ascending, non-zero,
  duplicate-free) signer order instead of silently hashing a wrong set.

### Added — CC-97: committee minimum-size floor (#241)

- `AAStarCommitteeValidator.minCommittee` (constructor `3`; `setMinCommittee` is
  owner-only with a **hard floor of 3** and bumps `configVersion`). `validate()`
  fails closed and `requiredQuorum()` returns the unsatisfiable sentinel when
  the **frozen** pool is below it. Restores the floor agreed on 2026-08-16 that
  was lost when the global-N model was scrapped for the per-proposal rewrite:
  without it `ceil(2N/3)` degenerates at tiny N, so **N=1 gave quorum 1** and a
  single staked node cleared tier-2/3.
- **Pubkey uniqueness** (`nodeByPubkey` reverse lock) maintained through a
  shared bind/unbind seam on every key-state transition, including intra-batch
  duplicates. Without it the floor is satisfiable with fewer real keys than
  nodes — the bootstrap path previously allowed one key under two nodeIds.
- `setRegistry` / `setRequireStake` / `setMinStake` bump `configVersion` via a
  new `_onEligibilityConfigChanged` hook, so a snapshot pinned under one
  eligibility policy is not reused under another.

### Known limitations (unchanged by this release)

- **The floor is over the frozen REGISTERED pool, not a stake-verified one.**
  The configVersion bump invalidates old snapshots; it does not make the next
  one stake-clean, since nodes stay registered until `syncNode` evicts them.
  Closing that needs eligible-set accounting + "currently staked", blocked on
  the SuperPaymaster unbonding semantics (CC-112).
- **With committee mode off (`epochLength == 0`) the legacy whole-set path still
  has no floor and no quorum** — pre-existing behaviour, and the deploy script
  ships committee mode off deliberately. Giving that fallback a quorum would
  re-introduce the unscalable global-N model, so the alternative (an
  account-side gate before committee activation) is open with
  `airaccount-contract`.
- The over-issue verifier still adjudicates against the token's **current**
  `isOverIssued()` state, so a repaired supply can flip a once-justified slash.
  It remains testnet/E2E-only and **must not be wired to a slash-capable
  production deployment**.

## [1.14.0] — 2026-08-18 — CC-98 per-proposal committee BLS validator (retroactive entry)

Recorded here after the fact: `v1.14.0` was tagged and released on GitHub
without a changelog entry. Content is the CC-98 per-proposal random-committee
validator (`AAStarCommitteeValidator`, Sepolia
`0x1A8Db639b5d8Bd5742edB083656EDD56f416cd64`) plus the snapshot keeper and the
aggregator Merkle proof generator (PRs #236–#239).

## [1.13.1] — 2026-08-15 — CC-89 follow-up: aggregator-default alignment + audit/watcher bootstrap fail-closure

Backward-compatible hardening patch (raised on CC-90 by the KMS工兵: the DVT
code default `AUDIT_BLS_AGGREGATOR_ADDRESS` was a stale pre-CC-89 address).
Every touched path is opt-in (offline audit + guardian watcher, both default
off) — no change to default runtime behaviour, no breaking change. SP / SDK /
airaccount / paper need no changes; KMS only updates the watcher env example.

### Changed

- **Aggregator default aligned** `0xF51c0298…` (stale, SP's pre-CC-89 canonical)
  → `0x174b60bB462b00550F0EC7Bc35Fe39dDB6310158` (SP production A' 4.3.0).
  Tracks the real aggregator rotation that shipped with CC-89.

### Added (fail-closed hardening)

- **`aggregator-bootstrap-guard.ts`** (pure, shared) — one fail-closed policy
  for both audit consumers: reject a provider chain ≠ `AUDIT_CHAIN_ID`, and
  reject the Sepolia default silently inherited **off-Sepolia** unless
  `AUDIT_BLS_AGGREGATOR_ADDRESS` is set explicitly (a non-empty default
  otherwise masks the unset case).
- **`auditBlsAggregatorAddressFromEnv`** (`configuration.ts`) — tracks whether
  the aggregator address was set explicitly (not the resolved value).
- **Interface probe at bootstrap** — the offline rule (`getBLSPublicKey` +
  `validatorAtSlot`) and the guardian watcher (`validatorAtSlot` +
  `proposalSignersCommitment`) each statically exercise the exact methods they
  call at runtime, so a wrong-but-deployed address fails-closed at startup
  instead of fail-open per tick. New `BlockchainService.getChainId()` /
  `probeBlsAggregator()`.
- `.gitignore`: `guardian-operators.json` (production guardian EOA keys).

### Notes

- Codex Tier-1: 5 rounds, final verdict CLEAN (0 Critical/High/Medium/Low). One
  Medium (a hard canonical-identity address/codehash pin) deferred with
  rationale — it would false-disable on legitimate SP aggregator redeploys; the
  silent-default footgun this patch closes is the real issue.
- docs `cc89-e2e-record.md`: distinguishes the E2E throwaway aggregator from
  production.

## [1.13.0] — 2026-08-15 — CC-89 stage-2: over-issue guardian-collusion slash (testnet-E2E proven)

Production release. Adds the DVT half of the CC-89 guardian-collusion slashing
mechanism — the fraud-proof path that punishes ≥m colluding guardians who pass a
fraudulent over-issue slash — and proves the whole chain end-to-end on Sepolia
with SuperPaymaster.

### Added

- **`OverIssueFraudProofVerifier`** (`contracts/`, #223) + `IFraudProofVerifier`
  — the on-chain `verify()` (fail-closed view) that
  `BLSAggregator.executeGuardianSlash` calls: 5 checks (fraudProofId
  content-binding, canonical claimedSigners, A'-commitment reconstruction
  binding the disputed token, `guiltyGuardians ⊆ claimedSigners`,
  `isOverIssued(token)==false`). 16 Foundry tests + TS↔Solidity golden vector.
- **Guardian-slash watcher** (`src/modules/audit/guardian-slash-watcher.*`,
  #224) — in-process, opt-in (`AUDIT_GUARDIAN_WATCH_ENABLED`, default off),
  fail-closed: captures each `SlashExecuted`'s signer address set at the
  execution block into a 3-area durable store (verified / quarantine /
  dead-letter), the irreversible-A' data-availability layer. Restart-safe
  cursor.
- **Fraud-proof assembler** (`guardian-fraud-proof-assembler.ts`, #225) — builds
  the `(fraudProofId, guiltyGuardians, fraudProof)` the verifier accepts;
  refuses doomed/harmful inputs.
- **Stage-0 design + E2E runbook + shipping plan + E2E record** (docs/design/,
  #221/#226 + this release) — threat model, A' spec, cross-repo evidence
  convention, and the authoritative Sepolia E2E record for the RepCredit paper.
- **Joint-testnet tooling** — `DeployOverIssueVerifier.s.sol` (#227),
  `cc89-cosign.mjs` + `cc89-e2e-finish.mjs` + `MockOverIssuableToken.sol`
  (#229), `/goal` shipping-pipeline command.

### Verified

- **Testnet E2E PASSED on Sepolia** (CC-89): SP `verifyAndExecute` → A'
  commitment → DVT fraud proof → `executeGuardianSlash` (tx `0xb870688e…91ba`) →
  3 guardians' ROLE_DVT stake 30e18 → 0 → auto-eject. The paper's `ρ` detection
  half is now "implemented + testnet-verified" for the on-chain-objective
  (over-issue) class.

### Fixed (security)

- **`.gitignore`** (#228) — drop the stale `!node_dev_001.json` un-ignore that
  force-included a BLS private-key filename; all `node_dev_*.json` now ignored.

### Deferred (Phase-3 / gated)

- Trustless historical-state over-issue proof (BLOCKHASH + storage proof,
  bounded challenge window); watcher wrapped-call trace resolution; liveness
  class (gated on CC-29); production arming of an on-chain-objective slash rule.

## [1.3.0] — 2026-06-16 — node hardening + dependency pinning

### Added

- **Per-IP rate limiting** on `/signature/*` (#50 ⑦; opt-in
  `RATE_LIMIT_ENABLED`) — bounds pre-auth on-chain RPC amplification; over-limit
  → 429.
- **Multi-channel large-spend notification** (#52; Telegram first; opt-in
  `NOTIFY_ENABLED`) — after a high-value co-sign, fire-and-forget alerts the
  user; never blocks/fails signing.
- **Out-of-band confirmation, scheme A** (#50 ⑤; opt-in `CONFIRM_ENABLED`) — a
  high-value co-sign is **withheld** until the user approves a one-time token
  sent over an independent channel;
  `POST /signature/confirm {userOpHash, token}` releases it. **Fail-closed** if
  undeliverable. Single-use + TTL. The defense against owner-key compromise.
- **`scripts/check-deps.mjs`** — built-in upstream/downstream dependency check
  (release tags + on-chain presence vs the pinned baseline).
- **Pre-commit secret scanner** (`scripts/git-hooks/`) — blocks committing
  secret files / credentials; `prepare` sets `core.hooksPath`.
- README **上下游依赖 (PINNED)** section.

### Changed (consumer-facing)

- `POST /signature/sign` may return
  `{ status: "pending_confirmation", userOpHash }` instead of a signature when
  `CONFIRM_ENABLED` + the op is high-value. Consumers (aastar-sdk) must handle
  this response and the `/signature/confirm` flow.

### Dependencies

- Pinned: SuperPaymaster `v5.4.0-beta.1-redeploy`, airaccount-contract
  `v0.19.0-beta.2`, AirAccount `v0.23.0`.
- **Re-pinned SuperPaymaster PolicyRegistry (2026-06-16 fresh Sepolia
  redeploy)**:
  `0x37e4E40e69Fb7d5C3fbAA0F52A4002D27472Ff29 → 0x8c2488d46d5447418558c38AA6441720df656094`
  **identical source/logic** — `PolicyRegistry.sol` is byte-for-byte the same as
  the integrated `v5.4.0-beta.1`; the deployed bytecode differs only by the
  `immutable` constructor args (new timelock/guardian/initialConsumer), and the
  `checkPolicy(address,address,address,uint256,bytes4) → (uint8,uint256)` ABI is
  unchanged. The whole v5.4 stack — SuperPaymaster proxy, Registry,
  TimelockController, X402Facilitator — was redeployed under the annotated tag
  `v5.4.0-beta.1-redeploy`, which ships **no GitHub release**. The node's
  layer-1 `checkPolicy` read was re-verified against the new registry
  (`decision=0 ALLOW`). Update `POLICY_REGISTRY_ADDRESS` to the new address when
  `POLICY_ENABLED=true`.
- **Re-pinned airaccount-contract `v0.18.0-beta.2 → v0.19.0-beta.2`**
  (redeploy): `AAStarBLSAlgorithm`
  `0xA9EE4f8A… → 0x68c381Ad3A2e3380F22840008027E9Ec2783F43A`. **No Solidity
  logic change** — verifier/wire identical; the node's on-chain BLS validate was
  re-verified `= 0` against the new contract. Address-pin update only, no
  code/signing change.
- Re-pinned AirAccount `v0.22.0 → v0.23.0` (Sigsum transparency log; orthogonal
  to the ownerAuth contract — node unaffected).
- `scripts/check-deps.mjs` upgraded to resolve each dependency's canonical
  address from its committed **deploy-config JSON on the default branch**
  (`deployments/config.sepolia.json`), not just GitHub release notes — this is
  what catches a **doc-less redeploy** shipped under an annotated `*-redeploy`
  tag with no release (exactly how the PolicyRegistry move above slipped past
  the old release-only check). It also scans all tags and flags
  `-redeploy`/variant tags. Run via `npm run check-deps`.

### Notes

- All gates are opt-in (default off → behavior unchanged). Email + Nostr
  channels deferred to a later version (#52).

## [1.2.0] — 2026-06-16 — DVT v1 program RELEASED + aNode node service

Marks the cross-repo **DVT v1** milestone: protocol frozen, all four
implementing repos delivered, real on-chain evidence chain complete, and all
program issues closed (coordination hub
[#42](https://github.com/AAStarCommunity/YetAnotherAA-Validator/issues/42)
closed). This repo (the **aNode** reference node) ships the operational tooling.

### Added

- **aNode node service & ops** — `scripts/e2e/dvt-nodes.sh` one-click
  `start/status/info/logs/stop` for N running nodes; `gen-nodes.mjs`,
  `selftest.mjs`, `realnode-e2e.mjs`, `handleops-tx.mjs`.
- **Real-node E2E proven on Sepolia** — 3 running v1.1.0 nodes co-sign (Stage-1
  gated) → aggregate → `AAStarBLSAlgorithm.validate = 0 VALID`; negative control
  = 1. Independently reproduced SDK-side by aastar-sdk #76.
- **Docs** — `docs/aNode-dvt-operations.md` (operations runbook:
  start/monitor/stop/ recover/error/fix + production aNode startup);
  `docs/design/dvt-e2e-and-production.md` (production-readiness design); README
  retitled **“aNode DVT 说明”** with a Features section.

### Cross-repo (DVT v1, all CLOSED)

- SuperPaymaster #283 (`ROLE_DVT` + IPolicyRegistry, deployed v5.4.0-beta.1) ·
  airaccount-contract #110 (on-chain combined-sig validate, full handleOps
  Tier2/3) · AirAccount #70 (C1 binding vector) · aastar-sdk #63 (SDK assembly +
  real-node E2E) · Brood #3 (PGL incentive). Shared format byte-aligned: DST
  `_POP_`, EIP-2537 encoding, registration-slot bit order, `[nodeIds][blsSig]`
  wire.

### Production hardening (tracked separately, NOT in v1 scope)

node BLS key → KMS/HSM · M-of-N real operators · public node URLs · #40 Stage 2
passkey-owner auth · out-of-band confirmation · live slashing · mainnet audit.

## [1.1.0] — 2026-06-15 — DVT Fix 2 (Stage 1 + Stage 2)

The DVT node-side release of the cross-repo **DVT program** (coordination hub:
`AAStarCommunity/YetAnotherAA-Validator#42`). Turns the signer into a true
second factor that survives owner-key compromise.

### Added

- **Stage 1 — owner-authorization gate** on `POST /signature/sign` (#41). The
  node co-signs only when the request carries a valid account-owner ECDSA
  signature (`ownerAuth`, EIP-191) over the **authoritative `userOpHash` derived
  on-chain** via `EntryPoint.getUserOpHash` — never a caller-supplied hash.
  Closes the cross-account oracle hole; uniformly fail-closed with **403** on
  any failure.
- **Stage 2 — independent policy gate** (`PolicyService`, #43/#44), two layers
  ANDed:
  - **Layer 2 (node-operator floor, local):** per-tx native cap +
    recipient/contract allowlist; owner and CA cannot change it.
  - **Layer 1 (per-account, on-chain):** `IPolicyRegistry.checkPolicy` against
    the SuperPaymaster-deployed registry; co-signs only on
    `ALLOW`/`REQUIRE_DVT`, refuses on `REJECT` and any unknown decision
    (fail-closed).
  - Decodes `execute`/`executeBatch` and extracts ERC-20
    `transfer`/`transferFrom`/ `approve` amounts so per-asset limits apply to
    tokens, not just native ETH.
  - Owner-auth runs **before** the policy gate (no pre-auth policy oracle /
    registry RPC).
  - Opt-in via `POLICY_ENABLED` (default off); fail-fast if enabled with no
    rules.
- **Normative signing-format spec** `docs/design/dvt-node-protocol.md` +
  cross-repo **golden vector**
  (`hash_to_curve(userOpHash, DST=BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_)`).
- **Policy governance design** `docs/design/dvt-policy-governance.md`.
- `BlockchainService.checkPolicy` / `getAccountOwner` / `getUserOpHash` read
  paths.

### Changed (behavior)

- `POST /signature/sign` now **requires** `ownerAuth` and rejects unauthorized
  or out-of-policy requests with **403**. Callers integrated before Stage 1 must
  send the owner signature. (Aggregation/verify endpoints unchanged.)

### Security

- Verified end-to-end against the live Sepolia `PolicyRegistry`
  (`0x37e4E40e69Fb7d5C3fbAA0F52A4002D27472Ff29`).
- Passed a 4-round adversarial PK review (DeepSeek → Sonnet → Opus → Codex);
  fixes include a fail-open registry decision, a gate-ordering oracle, and a
  selector-collision allowlist bypass. 36/36 tests.

### Config

```
POLICY_ENABLED=true
POLICY_REGISTRY_ADDRESS=0x37e4E40e69Fb7d5C3fbAA0F52A4002D27472Ff29   # Sepolia
POLICY_ETH_SENTINEL=0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE
POLICY_PER_TX_MAX_WEI=...            # optional native cap
POLICY_RECIPIENT_ALLOWLIST=0x..,0x.. # optional contract+recipient allowlist
```

### Known follow-ups (v1.1.x)

- Independent (non-noble) RFC-9380 reference vector for the golden test.
- V8 `executeUserOp` selector decoding (currently fail-closed when policy on).
- Cross-repo on-chain E2E of a full combined signature (KMS/P256 main + DVT
  aggregate).
