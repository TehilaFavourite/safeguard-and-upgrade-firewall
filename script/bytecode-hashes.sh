#!/usr/bin/env bash
# Bytecode-hash check for toolchain changes (ADR 0022).
#
# Prints keccak256 of each contract's init code (`bytecode`) and runtime code (`deployedBytecode`)
# with every solc CBOR metadata blob removed, so a change to comments, NatSpec or SPDX headers
# (which only changes the metadata hash) leaves the hashes unchanged.
#
# A blob is removed only if it matches solc's metadata layout exactly (53 bytes):
#   a2 64 'ipfs' 58 22 <34-byte multihash> 64 'solc' 43 <3-byte version> 00 33
# Every match is removed, not only the trailing one: GuardFactory's init code embeds the SafeFirewallGuard
# creation code, and with it the guard's own metadata blob.
set -euo pipefail

CONTRACTS=(SafeFirewallGuard GuardFactory GuardPolicy)
BLOB='a264697066735822[0-9a-f]{68}64736f6c6343[0-9a-f]{6}0033'

forge build >/dev/null

printf '%-18s %-17s %-6s %s\n' contract artifact blobs keccak256-stripped
for c in "${CONTRACTS[@]}"; do
    for kind in bytecode deployedBytecode; do
        code=$(forge inspect "${c}" "${kind}")
        code=${code#0x}
        blobs=$(grep -oE "${BLOB}" <<<"${code}" | wc -l | tr -d ' ')
        if [ "${blobs}" -eq 0 ]; then
            echo "no metadata blob found in ${c} ${kind}: layout changed, update this script" >&2
            exit 1
        fi
        stripped=$(sed -E "s/${BLOB}//g" <<<"${code}")
        printf '%-18s %-17s %-6s %s\n' "${c}" "${kind}" "${blobs}" "$(cast keccak "0x${stripped}")"
    done
done
