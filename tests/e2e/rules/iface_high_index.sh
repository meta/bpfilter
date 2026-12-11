#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# Interface with an index above 65535: meta.iface must compare all of its bits
IFACE_IDX=$((65536 + 1000 + (_TEST_HASH & 0x7fff)))
IFACE_HOST="ifh_${_SHORT_ID}"
IFACE_NS="ifn_${_SHORT_ID}"
IFACE_HOST_IP="100.64.${_OCTET3}.1/30"
IFACE_NS_IP="100.64.${_OCTET3}.2/30"
IFACE_NS_IP_ADDR="100.64.${_OCTET3}.2"

# The interface keeps its index when it moves to the namespace
ip link add ${IFACE_NS} index ${IFACE_IDX} type veth peer name ${IFACE_HOST}
cleanup() {
    ip link delete "${IFACE_HOST}" 2>/dev/null || true
    destroy_sandbox
}

ip link set ${IFACE_NS} netns ${NETNS_NAME}
ip addr add ${IFACE_HOST_IP} dev ${IFACE_HOST}
ip link set ${IFACE_HOST} up
ip netns exec ${NETNS_NAME} ip addr add ${IFACE_NS_IP} dev ${IFACE_NS}
ip netns exec ${NETNS_NAME} ip link set ${IFACE_NS} up

ping -c 1 -W 0.5 ${IFACE_NS_IP_ADDR}

for hook in BF_HOOK_XDP BF_HOOK_TC_INGRESS; do
    # Rule 0 uses the low 16 bits of the index only: it must not match
    ${FROM_NS} ${BFCLI} ruleset set --from-str "chain c ${hook}{ifindex=${IFACE_IDX}} ACCEPT rule meta.iface eq $((IFACE_IDX & 0xffff)) icmp.type eq echo-request counter DROP rule meta.iface eq ${IFACE_IDX} icmp.type eq echo-request counter DROP"
    (! ping -c 1 -W 0.5 ${IFACE_NS_IP_ADDR})
    test "$(get_counter c 0)" = "0"
    test "$(get_counter c 1)" = "1"

    # Outside of the namespace, the index has no name: it's printed as is,
    # and can be parsed back
    header=$(nsenter --mount=${WORKDIR}/ns/mnt ${BFCLI} chain get --name c | head -n 1)
    test "${header}" = "chain c ${hook}{iface=${IFACE_IDX}} ACCEPT"
    ${BFCLI} ruleset set --dry-run --from-str "${header}"

    ${FROM_NS} ${BFCLI} ruleset flush
done
