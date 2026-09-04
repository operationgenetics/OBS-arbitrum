#!/usr/bin/env bash
# Stamp a deployed OBS address into every metadata artefact.
#
# The repository ships these files with a zero-address placeholder on
# purpose. Publishing a token list, a `wallet_watchAsset` payload or an
# assets entry that names an address is a claim that the code at that
# address is the code in this repository, and that claim is only true
# once a deployment of *this* source has actually happened. A stale
# address left over from an earlier revision points wallets at a
# different contract, which is why it is not committed here.
#
# Usage: tools/stamp-token-address.sh 0x<deployed OBS address>
set -euo pipefail

ADDR="${1:-}"
if [[ ! "$ADDR" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
    echo "usage: $0 0x<40 hex chars>" >&2
    exit 1
fi
if [[ "$ADDR" == "0x0000000000000000000000000000000000000000" ]]; then
    echo "refusing to stamp the zero address" >&2
    exit 1
fi

cd "$(dirname "$0")/.."
PLACEHOLDER="0x0000000000000000000000000000000000000000"

# Verify the address actually holds code before advertising it.
if command -v cast >/dev/null 2>&1; then
    RPC="${ARBITRUM_RPC_URL:-https://arb1.arbitrum.io/rpc}"
    CODE="$(cast code "$ADDR" --rpc-url "$RPC" 2>/dev/null || echo 0x)"
    if [[ "$CODE" == "0x" || -z "$CODE" ]]; then
        echo "warning: $ADDR has no code on $RPC" >&2
    fi
fi

for f in token-metadata/info.json token-metadata/tokenlist.json index.html; do
    [[ -f "$f" ]] && sed -i "s/${PLACEHOLDER}/${ADDR}/g" "$f"
done

OLD="assets/blockchains/arbitrum/assets/${PLACEHOLDER}"
NEW="assets/blockchains/arbitrum/assets/${ADDR}"
if [[ -d "$OLD" ]]; then
    mv "$OLD" "$NEW"
    sed -i "s/${PLACEHOLDER}/${ADDR}/g" "$NEW/info.json"
fi

echo "Stamped $ADDR into token metadata."
