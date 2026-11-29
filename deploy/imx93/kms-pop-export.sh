#!/usr/bin/env bash
# Export THIS board's DeployLive PoP for one guardian slot, signed by the board's KMS TEE.
# Runs ON THE BOARD (root: it reads the KMS handoff env). Sends no transaction; the BLS key never
# leaves the TEE. The output is a dvt-pop-partial/1 file with no secret in it: hand it to whoever
# merges the partials (`reregister-guardians.mjs --merge --roster`).
#
#   kms-pop-export.sh <slot> <pop-request.json> <BLSAggregator.sol> <sp-commit> <rpc-url> <out-partial.json>
#   kms-pop-export.sh --identity
#
# --identity prints one public JSON line {"nodeId","operator","publicKeyEip2537"} and exits. That is
# what the board sends a coordinator for the guardian roster. No signer token, no URL, no key material.
#
# The guardian's registered (operator) address is the board's KMS-held secp256k1 key, KEEPER_ADDRESS
# in the handoff env, unless GUARDIAN_OPERATOR is set in the environment. The chain id is read from
# the request. The handoff file is parsed as data (four keys only): it is never sourced.
# set +x is the first command so a traced shell (bash -x) cannot print the signer token.
set +x
set -euo pipefail

usage() {
  echo "usage: kms-pop-export.sh <slot> <pop-request.json> <BLSAggregator.sol> <sp-commit> <rpc-url> <out-partial.json>" >&2
  echo "       kms-pop-export.sh --identity" >&2
  exit 64
}

abs() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }

IDENTITY=0
if [ $# -eq 1 ] && [ "$1" = "--identity" ]; then
  IDENTITY=1
elif [ $# -eq 6 ]; then
  SLOT=$1
  REQ=$(abs "$2")
  SRC=$(abs "$3")
  COMMIT=$4
  RPC=$5
  OUT=$(abs "$6")
else
  usage
fi

ROOT=${DVT_ROOT:-/opt/dvt-build}
NODE=${NODE_BIN:-/opt/node20/bin/node}
HANDOFF=${KMS_HANDOFF_ENV:-/etc/airaccount/dvt-handoff.env}
STATE=${NODE_STATE_FILE:-$ROOT/node_state.json}

need=("$STATE" "$HANDOFF")
if [ "$IDENTITY" != 1 ]; then
  need+=("$REQ" "$SRC" "$ROOT/deploy/reregister-guardians.mjs")
fi
for f in "${need[@]}"; do
  [ -f "$f" ] || { echo "✗ missing $f" >&2; exit 1; }
done

# KEY=VALUE lines only. No expansion, no execution. Optional one pair of matching quotes is removed.
# Anything other than the four public/signer keys is ignored. Values are never echoed.
unset RUST_SIGNER_URL RUST_SIGNER_TOKEN KMS_BLS_PUBKEY KEEPER_ADDRESS # only this handoff counts
load_handoff() {
  local line key val q
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      ''|\#*) continue ;;
    esac
    line=${line#export }
    key=${line%%=*}
    case $key in
      RUST_SIGNER_URL|RUST_SIGNER_TOKEN|KMS_BLS_PUBKEY|KEEPER_ADDRESS) ;;
      *) continue ;;
    esac
    val=${line#"$key"=}
    if [ "${#val}" -ge 2 ]; then
      q=${val:0:1}
      if { [ "$q" = '"' ] || [ "$q" = "'" ]; } && [ "${val: -1}" = "$q" ]; then
        val=${val:1:${#val}-2}
      fi
    fi
    printf -v "$key" '%s' "$val"
    export "$key"
  done < "$HANDOFF"
}
load_handoff
[ -n "${RUST_SIGNER_URL:-}" ] || { echo "✗ RUST_SIGNER_URL not set in $HANDOFF" >&2; exit 1; }
OPERATOR=${GUARDIAN_OPERATOR:-${KEEPER_ADDRESS:-}}
[ -n "$OPERATOR" ] || { echo "✗ no operator address: set GUARDIAN_OPERATOR or KEEPER_ADDRESS" >&2; exit 1; }

OUTF=""
if [ "$IDENTITY" != 1 ]; then
  umask 077
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  OUTF=$TMP/node.json
fi

# Key-less node file from node_state.json: the compressed public key becomes EIP-2537, and it must
# be the key the KMS reports in the handoff (KMS_BLS_PUBKEY). The signer token is not passed to node.
cd "$ROOT"
STATE="$STATE" OPERATOR="$OPERATOR" KMS_BLS_PUBKEY="${KMS_BLS_PUBKEY:-}" OUTF="$OUTF" IDENTITY="$IDENTITY" \
  env -u RUST_SIGNER_TOKEN -u RUST_SIGNER_URL \
  "$NODE" --input-type=module -e '
import { readFileSync, writeFileSync } from "fs";
import { bls12_381 as bls } from "@noble/curves/bls12-381.js";
import { ethers } from "ethers";
const raw = readFileSync(process.env.STATE, "utf8");
let s;
try {
  s = JSON.parse(raw);
} catch {
  console.error("node_state is not valid JSON (details withheld)");
  process.exit(1);
}
if (s.privateKey) { console.error("✗ node_state has a privateKey: this script is for KMS-TEE (key-less) boards"); process.exit(1); }
const hex = String(s.publicKey || "").replace(/^0x/, "");
const kms = String(process.env.KMS_BLS_PUBKEY || "").replace(/^0x/, "").toLowerCase();
if (!kms || hex.toLowerCase() !== kms) { console.error("✗ node_state publicKey differs from KMS_BLS_PUBKEY"); process.exit(1); }
const a = bls.G1.Point.fromHex(hex).toAffine();
const fp = x => x.toString(16).padStart(128, "0");
const operator = ethers.getAddress(process.env.OPERATOR);
const publicKeyEip2537 = "0x" + fp(a.x) + fp(a.y);
if (process.env.IDENTITY === "1") {
  if (typeof s.nodeId !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(s.nodeId)) {
    console.error("✗ node_state nodeId is not a 0x 32-byte hex value (not printed)");
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({ nodeId: s.nodeId, operator, publicKeyEip2537 }) + "\n");
} else {
  writeFileSync(process.env.OUTF, JSON.stringify({
    nodeName: s.nodeName || "dvt-kms-tee",
    nodeId: s.nodeId,
    operator,
    publicKeyEip2537,
    signer: "kms",
  }, null, 2));
}
'
if [ "$IDENTITY" = 1 ]; then
  exit 0
fi

CHAIN_ID=$("$NODE" -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).chainId)' "$REQ")
printf 'RPC_URL=%s\n' "$RPC" >"$TMP/rpc.env"

echo "• slot $SLOT, chain $CHAIN_ID, operator $OPERATOR"
"$NODE" deploy/reregister-guardians.mjs \
  --plan "$REQ" --sp-aggregator-source "$SRC" --sp-commit "$COMMIT" \
  --env "$TMP/rpc.env" --chain-id "$CHAIN_ID" \
  --nodes "$TMP/node.json" --slot "$SLOT" --export-pop "$OUT"
