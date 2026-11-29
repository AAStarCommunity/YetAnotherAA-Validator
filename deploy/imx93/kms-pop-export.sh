#!/usr/bin/env bash
# Export THIS board's DeployLive PoP for one guardian slot, signed by the board's KMS TEE.
# Runs ON THE BOARD (root: it reads the KMS handoff env). Sends no transaction; the BLS key never
# leaves the TEE. The output is a dvt-pop-partial/1 file with no secret in it: hand it to whoever
# merges the partials (`reregister-guardians.mjs --merge`).
#
#   kms-pop-export.sh <slot> <pop-request.json> <BLSAggregator.sol> <sp-commit> <rpc-url> <out-partial.json>
#
# The guardian's registered (operator) address is the board's KMS-held secp256k1 key, KEEPER_ADDRESS
# in the handoff env, unless GUARDIAN_OPERATOR is set. The chain id is read from the request.
set -euo pipefail

[ $# -eq 6 ] || {
  echo "usage: kms-pop-export.sh <slot> <pop-request.json> <BLSAggregator.sol> <sp-commit> <rpc-url> <out-partial.json>" >&2
  exit 64
}
SLOT=$1
abs() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
REQ=$(abs "$2")
SRC=$(abs "$3")
COMMIT=$4
RPC=$5
OUT=$(abs "$6")

ROOT=${DVT_ROOT:-/opt/dvt-build}
NODE=${NODE_BIN:-/opt/node20/bin/node}
HANDOFF=${KMS_HANDOFF_ENV:-/etc/airaccount/dvt-handoff.env}
STATE=${NODE_STATE_FILE:-$ROOT/node_state.json}

for f in "$REQ" "$SRC" "$STATE" "$HANDOFF" "$ROOT/deploy/reregister-guardians.mjs"; do
  [ -f "$f" ] || { echo "✗ missing $f" >&2; exit 1; }
done

umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# The handoff env holds the signer tokens: load it, never print it.
set -a
# shellcheck disable=SC1090
. "$HANDOFF"
set +a
[ -n "${RUST_SIGNER_URL:-}" ] || { echo "✗ RUST_SIGNER_URL not set in $HANDOFF" >&2; exit 1; }
OPERATOR=${GUARDIAN_OPERATOR:-${KEEPER_ADDRESS:-}}
[ -n "$OPERATOR" ] || { echo "✗ no operator address: set GUARDIAN_OPERATOR or KEEPER_ADDRESS" >&2; exit 1; }

# Key-less node file from node_state.json: the compressed public key becomes EIP-2537, and it must
# be the key the KMS reports in the handoff (KMS_BLS_PUBKEY).
cd "$ROOT"
STATE="$STATE" OPERATOR="$OPERATOR" OUTF="$TMP/node.json" "$NODE" --input-type=module -e '
import { readFileSync, writeFileSync } from "fs";
import { bls12_381 as bls } from "@noble/curves/bls12-381.js";
import { ethers } from "ethers";
const s = JSON.parse(readFileSync(process.env.STATE, "utf8"));
if (s.privateKey) { console.error("✗ node_state has a privateKey: this script is for KMS-TEE (key-less) boards"); process.exit(1); }
const hex = String(s.publicKey || "").replace(/^0x/, "");
const kms = String(process.env.KMS_BLS_PUBKEY || "").replace(/^0x/, "").toLowerCase();
if (!kms || hex.toLowerCase() !== kms) { console.error("✗ node_state publicKey differs from KMS_BLS_PUBKEY"); process.exit(1); }
const a = bls.G1.Point.fromHex(hex).toAffine();
const fp = x => x.toString(16).padStart(128, "0");
writeFileSync(process.env.OUTF, JSON.stringify({
  nodeName: s.nodeName || "dvt-kms-tee",
  nodeId: s.nodeId,
  operator: ethers.getAddress(process.env.OPERATOR),
  publicKeyEip2537: "0x" + fp(a.x) + fp(a.y),
  signer: "kms",
}, null, 2));
'
CHAIN_ID=$("$NODE" -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).chainId)' "$REQ")
printf 'RPC_URL=%s\n' "$RPC" >"$TMP/rpc.env"

echo "• slot $SLOT, chain $CHAIN_ID, operator $OPERATOR"
"$NODE" deploy/reregister-guardians.mjs \
  --plan "$REQ" --sp-aggregator-source "$SRC" --sp-commit "$COMMIT" \
  --env "$TMP/rpc.env" --chain-id "$CHAIN_ID" \
  --nodes "$TMP/node.json" --slot "$SLOT" --export-pop "$OUT"
