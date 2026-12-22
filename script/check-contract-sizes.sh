#!/usr/bin/env bash
# Contract size gate. EIP-170 limits runtime code to 24,576 bytes and EIP-3860 limits init code to
# 49,152 bytes. Since the factory-size change (docs/factory-size-plan.md) GuardFactory no longer
# embeds the guard in its runtime, only in its init code, so the guard gets the EIP-170 budget minus
# a 576 B margin (owner, 2026-12-22), and the factory's init code is gated against EIP-3860.
# GuardPolicy (ADR 0026) is a separate deployment, gated against EIP-170.
set -euo pipefail

GUARD_MAX="${GUARD_MAX:-24000}"
FACTORY_MAX="${FACTORY_MAX:-24576}"
INIT_MAX="${INIT_MAX:-49152}"

sizes=$(forge build --sizes --json 2>/dev/null)
guard=$(jq -r '.SafeFirewallGuard.runtime_size' <<<"${sizes}")
guard_init=$(jq -r '.SafeFirewallGuard.init_size' <<<"${sizes}")
factory=$(jq -r '.GuardFactory.runtime_size' <<<"${sizes}")
factory_init=$(jq -r '.GuardFactory.init_size' <<<"${sizes}")
policy=$(jq -r '.GuardPolicy.runtime_size' <<<"${sizes}")

status=0
if [ "${guard}" -gt "${GUARD_MAX}" ]; then
    echo "SafeFirewallGuard runtime ${guard} B exceeds ${GUARD_MAX} B"
    status=1
fi
if [ "${guard_init}" -gt "${INIT_MAX}" ]; then
    echo "SafeFirewallGuard init ${guard_init} B exceeds EIP-3860's ${INIT_MAX} B"
    status=1
fi
if [ "${factory}" -gt "${FACTORY_MAX}" ]; then
    echo "GuardFactory runtime ${factory} B exceeds ${FACTORY_MAX} B"
    status=1
fi
if [ "${factory_init}" -gt "${INIT_MAX}" ]; then
    echo "GuardFactory init ${factory_init} B exceeds EIP-3860's ${INIT_MAX} B (it embeds the guard init code: ${guard_init} B)"
    status=1
fi
if [ "${policy}" -gt "${FACTORY_MAX}" ]; then
    echo "GuardPolicy runtime ${policy} B exceeds EIP-170's ${FACTORY_MAX} B"
    status=1
fi
echo "sizes: SafeFirewallGuard runtime ${guard} B (max ${GUARD_MAX}), init ${guard_init} B (max ${INIT_MAX}); GuardFactory runtime ${factory} B (max ${FACTORY_MAX}), init ${factory_init} B (max ${INIT_MAX}); GuardPolicy runtime ${policy} B (max ${FACTORY_MAX})"
exit "${status}"
