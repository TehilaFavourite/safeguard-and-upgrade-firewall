#!/usr/bin/env bash
# Opcode gate (runtime code before the CBOR metadata; bytes after the marker are data).
# - SafeFirewallGuard (ADR 0020 decision 7): only ever READS other contracts, through STATICCALL.
#   Fails on CALL, DELEGATECALL or CALLCODE.
# - GuardPolicy (ADR 0026): stateless and inert. Fails on any external call (CALL, DELEGATECALL,
#   CALLCODE, STATICCALL), any storage or transient-storage access (SLOAD, SSTORE, TLOAD, TSTORE),
#   or CREATE, CREATE2, SELFDESTRUCT.
set -euo pipefail

# Prints the opcodes of a contract's runtime code before the metadata marker.
opcodes() {
    local code prefix marker="a264697066735822"
    code=$(forge inspect "$1" deployedBytecode)
    code="${code#0x}"
    prefix="${code%%${marker}*}"
    if [ "${prefix}" = "${code}" ]; then
        echo "metadata marker not found in $1 runtime code" >&2
        exit 1
    fi
    cast disassemble "0x${prefix}" | awk '{print $2}'
}

count() { grep -cE "$1" <<<"$2" || true; }

guard_ops=$(opcodes SafeFirewallGuard)
forbidden=$(count '^(CALL|DELEGATECALL|CALLCODE)$' "${guard_ops}")
staticcalls=$(count '^STATICCALL$' "${guard_ops}")
if [ "${forbidden}" != "0" ]; then
    echo "SafeFirewallGuard: ${forbidden} CALL/DELEGATECALL/CALLCODE opcode(s) in runtime code (expected 0)"
    exit 1
fi

policy_ops=$(opcodes GuardPolicy)
policy_forbidden=$(grep -E '^(CALL|DELEGATECALL|CALLCODE|STATICCALL|SLOAD|SSTORE|TLOAD|TSTORE|CREATE|CREATE2|SELFDESTRUCT)$' <<<"${policy_ops}" | sort | uniq -c | xargs || true)
if [ -n "${policy_forbidden}" ]; then
    echo "GuardPolicy: forbidden opcode(s) in runtime code (expected none): ${policy_forbidden}"
    exit 1
fi
echo "opcode check: ok (SafeFirewallGuard: 0 CALL/DELEGATECALL/CALLCODE, ${staticcalls} STATICCALL; GuardPolicy: no calls, storage, transient storage, CREATE or SELFDESTRUCT)"
