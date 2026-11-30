# Mainnet DVT guardians — operator addresses and BLS public keys

Recorded 2026-11-30 (UTC). Every value below came from command output. Each
board reported its own identity through
`deploy/imx93/kms-pop-export.sh --identity`, with tools at commit 70d96b9. The
EIP-2537 encodings and nodeIds were then recomputed independently from the
compressed keys, and the addresses' checksums were checked. All matched.

## Custody

- Each guardian's BLS key and its operator (keeper) EOA were generated inside
  that board's own OP-TEE by the AirAccount KMS TA (`aastar-kms-selfinit.sh`).
  Neither key can be exported.
- The TA allows one BLS key and one keeper key per board. The three keys sit on
  three separate boards, so the 2-of-3 threshold is real.
- Signing goes through KMS `127.0.0.1:3100` with an `X-Signer-Token`. DVT runs
  as the non-root user `dvt`, which has no access to `/dev/tee*`.
- PoP for registration is produced per board with
  `kms-pop-export.sh <slot> <pop-request> …`. The partials are combined offline
  with `reregister-guardians.mjs --merge … --roster …`.
- There is no key backup. If a board dies, that guardian must rotate to a new
  key and be re-registered.

## Guardians

| Slot | Guardian | Board                                                        | Operator address (TEE keeper EOA)            |
| ---- | -------- | ------------------------------------------------------------ | -------------------------------------------- |
| 1    | DVT1     | 93A (`mx93`, production KMS kms.aastar.io)                   | `0xCa23b643243E74F3A7502EAfa6cfB509b5E49b7C` |
| 2    | DVT2     | 93B (`mx93b`, test KMS1 kms1.aastar.io)                      | `0x2397062bD61fa878649A2D0Bc8adb06777ED204C` |
| 3    | DVT3     | 93C (`mx93c-dvt3`, KMS key custody only, no public endpoint) | `0x32cf181CB8AF60CA47a201aBC6752624087cB7F2` |

The slot numbers are a proposal. Assign the final slots in the roster when SP
sends the pop-request.

### BLS public keys

**DVT1 (93A)**

- compressed G1:
  `0x949ffed8a9a5bbd153714a6752f327ff94834c636a1e35acf8af3e405af01a5a0e6f8d6b76987722262b12a9865e1436`
- EIP-2537 G1:
  `0x00000000000000000000000000000000149ffed8a9a5bbd153714a6752f327ff94834c636a1e35acf8af3e405af01a5a0e6f8d6b76987722262b12a9865e1436000000000000000000000000000000000063ccae09f227cd32ec77af7444effcfc46c61b4f977617df5ec8efd7141bf99f025c266ceb695ed63e45a277d23516`
- nodeId: `0xf177545fd7889a4a0670944da3b3ae2ca12718cec89c830e59a05ebc4b6dd664`

**DVT2 (93B)**

- compressed G1:
  `0x854e3a638b262907f9edde383e5e364338a8a2943e87b43a6486762509d415a1de66d28901467b27ac4030ab99d183c9`
- EIP-2537 G1:
  `0x00000000000000000000000000000000054e3a638b262907f9edde383e5e364338a8a2943e87b43a6486762509d415a1de66d28901467b27ac4030ab99d183c9000000000000000000000000000000000123fc0c00b0a283c5f1b929fa37ef20dd530114b5b384ddc891c536c724309c64295bd236ed608c778e46e8fe532fc3`
- nodeId: `0xdcd2fe563f6e457d370111f7a6beaff7d85040cf2bf2bf94f5a424f24a41ece2`

**DVT3 (93C)**

- compressed G1:
  `0xabbedf97d685a6cb2b5c551a9f4d913d5afc845bdc197302ed6c846bb77c7dc80527f8dcad1662b5e4718ad1aae77358`
- EIP-2537 G1:
  `0x000000000000000000000000000000000bbedf97d685a6cb2b5c551a9f4d913d5afc845bdc197302ed6c846bb77c7dc80527f8dcad1662b5e4718ad1aae7735800000000000000000000000000000000161a01b530e4fb17c972a4864e3910a3cf007584fb3d668a0d1e5c53cad4aaeb0b6af3fd7647ed15de196f6550228fe7`
- nodeId: `0xbb7d374bbe1608a27090ffbbdff1121ef93252ddae85363459e59e047360bb1d`

## Operator decision (final, author 2026-11-30)

The operators are the boards' TEE keeper EOAs, as listed above. The author
accepts that these addresses hold the ROLE_DVT stake and depend on the boards.
Mainnet runs as a beta in the trusted-operator phase, and the author controls
all three boards and their tokens. The slot order 1/2/3 above is the proposal
handed to SP; SP fixes it in the chain-10 pop-request.

## Per-board storage and configuration

|                    | 93A (DVT1)                             | 93B (DVT2)                                               | 93C (DVT3)                                                                                  |
| ------------------ | -------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| ssh / Tailscale    | `mx93`, 100.121.187.3                  | `mx93b`, 100.69.249.7                                    | `mx93c-dvt3`, 100.71.43.84                                                                  |
| Location / network | CMU school                             | apartment, OneplusCMU3 (UniFi portal, auto-accept timer) | apartment for now; school after its MAC `80:a1:97:50:59:a9` is registered for @JumboPlusIoT |
| KMS role           | production KMS, kms.aastar.io          | test KMS1, kms1.aastar.io                                | key custody only, no tunnel                                                                 |
| TEE BLS key_id     | `b0b71b3a-7f17-4525-8c8b-24af73ab36c0` | `b98b857c-9078-4d38-bb80-170ecea1848a`                   | `06ca3e9c-1b57-47f9-ab78-b1681d03908f`                                                      |
| TEE keeper key_id  | `680936a0-dd1f-4e70-893f-23a5a7ec2fb5` | `328ff3d0-3008-40c7-9057-5b40905264df`                   | `0abb8b67-3295-4fa5-81c9-9c468f870f30`                                                      |

Common layout on every board:

- **KMS:**
  - `/opt/airaccount/kms-api-server` runs as user `kms` in groups
    `tee`/`teepriv`, with `DevicePolicy=closed`.
  - TA: `/lib/optee_armtz/4319f351-0b24-4097-b659-80ee4f824cdd.ta`.
  - Config: `/etc/airaccount/kms.env` (0600 root). It holds the key ids, signer
    tokens and API key. **Secrets: never print or copy them.**
  - Provisioning is closed: the `KMS_*_PROVISIONING` lines are removed after
    self-init.
- **KMS→DVT handoff:** `/etc/airaccount/dvt-handoff.env`
  (`RUST_SIGNER_URL=http://127.0.0.1:3100`, `RUST_SIGNER_REQUIRED=true`, token,
  BLS pubkey, keeper address).
- **DVT:**
  - `/opt/dvt-build` (1.16.0), running `/opt/node20/bin/node dist/main.js` as
    user `dvt`, which has no TEE access.
  - Config: `dvt.env` (0600). It currently holds the Sepolia validator
    `0x539B…`. The mainnet config follows SP's DeployLive.
  - `node_state.json` is key-less (`nodeId` and `publicKey` only).
  - Unit: `dvt.service` from `deploy/kms-tee/`.
- **Rollback:**
  - 93A keeps its v1.11.0 files as `*.v1.11.0`.
  - 93B keeps its v1.12.0 files as `*.v1.12.0`, plus
    `/root/backup-pre-tee-20261130.tgz` (old keystore and configs) and
    `/root/rollback.sh`.
  - 93C has `/root/factory-backup/`.
- **The old 93B identity is retired:** nodeId `0x9c1c…36af` (local keystore) and
  operator `0x1842…f613` (`dvt3-operator.key`). The old nodeId is still
  registered on the Sepolia validator `0x539B…`.

## Board software state (all three identical)

- DVT 1.16.0, KMS-TEE key-less, `/opt/dvt-build`, `dvt.service` from
  `deploy/kms-tee`.
- KMS 0.29.0 on all three boards. 93A and 93C run the same TA/host pair (TA
  sha256 `b0f6d0c0…`, host `9c985945…`). 93B keeps its own 0.29.0 build (TA
  `8ab7b671…`, host `191e3c30…`).
- `deploy/` at 70d96b9; `reregister-guardians.mjs` sha256 `6997d38a…`.
