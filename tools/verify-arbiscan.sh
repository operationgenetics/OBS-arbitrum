#!/usr/bin/env bash
# Verify both deployed runtimes on Arbiscan.
#
# `Obscura` deploys `PqcWotsVerifier` from inside its own constructor, so the
# verifier is a second address that Arbiscan knows nothing about until it is
# verified separately. Leaving it unverified would leave the code that
# actually checks post-quantum signatures unreadable on the explorer, which
# defeats the point of publishing the token's source at all.
#
# Usage: tools/verify-arbiscan.sh 0x<obscura> [0x<initialPqVerifier>]
set -euo pipefail

OBSCURA="${1:-}"
INITIAL_PQ_VERIFIER="${2:-0x0000000000000000000000000000000000000000}"

if [[ ! "$OBSCURA" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
    echo "usage: $0 0x<obscura address> [0x<initial pq verifier>]" >&2
    exit 1
fi
: "${ARBISCAN_API_KEY:?set ARBISCAN_API_KEY (see .env.example)}"

cd "$(dirname "$0")/.."
RPC="${ARBITRUM_RPC_URL:-https://arb1.arbitrum.io/rpc}"

# Ask the token which verifier it built, rather than trusting an argument.
WOTS_VERIFIER="$(cast call "$OBSCURA" "WOTS_VERIFIER()(address)" --rpc-url "$RPC")"
echo "Obscura:         $OBSCURA"
echo "PqcWotsVerifier: $WOTS_VERIFIER"

forge verify-contract "$OBSCURA" src/ObscuraProtocol.sol:Obscura \
    --chain arbitrum \
    --constructor-args "$(cast abi-encode 'constructor(address)' "$INITIAL_PQ_VERIFIER")" \
    --watch

forge verify-contract "$WOTS_VERIFIER" src/PqcWotsVerifier.sol:PqcWotsVerifier \
    --chain arbitrum \
    --watch

echo "Both runtimes verified."
