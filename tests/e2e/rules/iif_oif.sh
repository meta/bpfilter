#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# The sandbox namespace routes packets between the host and a second namespace:
#   host <-> ${VETH_NS} [sandbox] ${FWD_IN} <-> ${FWD_OUT} [${FWD_NETNS}]
FWD_NETNS="bffwd_${_SHORT_ID}"
FWD_IN="fwd_i_${_SHORT_ID}"
FWD_OUT="fwd_o_${_SHORT_ID}"
FWD_NET="198.18.${_OCTET3}.0/30"
FWD_IN_IP="198.18.${_OCTET3}.1/30"
FWD_IN_IP_ADDR="198.18.${_OCTET3}.1"
FWD_OUT_IP="198.18.${_OCTET3}.2/30"
FWD_OUT_IP_ADDR="198.18.${_OCTET3}.2"

cleanup() {
    ip netns delete "${FWD_NETNS}" 2>/dev/null || true
    destroy_sandbox
}

ip netns add ${FWD_NETNS}
ip link add ${FWD_IN} netns ${NETNS_NAME} type veth peer name ${FWD_OUT} netns ${FWD_NETNS}
${FROM_NS} ip addr add ${FWD_IN_IP} dev ${FWD_IN}
${FROM_NS} ip link set ${FWD_IN} up
ip netns exec ${FWD_NETNS} ip addr add ${FWD_OUT_IP} dev ${FWD_OUT}
ip netns exec ${FWD_NETNS} ip link set ${FWD_OUT} up
ip netns exec ${FWD_NETNS} ip route add default via ${FWD_IN_IP_ADDR}
${FROM_NS} sysctl -w net.ipv4.ip_forward=1
ip route add ${FWD_NET} via ${NS_IP_ADDR}

ping -c 1 -W 0.5 ${NS_IP_ADDR}
ping -c 1 -W 0.5 ${FWD_OUT_IP_ADDR}

# Send one echo request to $1, and expect the counter of rule 0 to be 0, and
# the counter of rule 1 to be 1.
expect_rule_1() {
    ping -c 1 -W 0.5 $1
    test "$(get_counter c 0)" = "0"
    test "$(get_counter c 1)" = "1"
    ${FROM_NS} ${BFCLI} ruleset flush
}

# Input interface: echo requests from the host are received on ${VETH_NS}.
# meta.iface is deprecated, and matches the input interface on these hooks.
for hook in "BF_HOOK_XDP{ifindex=${NS_IFINDEX}}" "BF_HOOK_TC_INGRESS{ifindex=${NS_IFINDEX}}" "BF_HOOK_NF_PRE_ROUTING{priorities=101-102}" "BF_HOOK_NF_LOCAL_IN{priorities=101-102}"; do
    for matcher in meta.iif meta.iface; do
        ${FROM_NS} ${BFCLI} ruleset set --from-str "chain c ${hook} ACCEPT rule ${matcher} eq ${FWD_IN} icmp.type eq echo-request counter ACCEPT rule ${matcher} eq ${VETH_NS} icmp.type eq echo-request counter ACCEPT"
        expect_rule_1 ${NS_IP_ADDR}
    done
done

# Output interface: echo replies to the host are sent on ${VETH_NS}.
# meta.iface matches the output interface on these hooks.
for hook in "BF_HOOK_TC_EGRESS{ifindex=${NS_IFINDEX}}" "BF_HOOK_NF_LOCAL_OUT{priorities=101-102}" "BF_HOOK_NF_POST_ROUTING{priorities=101-102}"; do
    for matcher in meta.oif meta.iface; do
        ${FROM_NS} ${BFCLI} ruleset set --from-str "chain c ${hook} ACCEPT rule ${matcher} eq ${FWD_IN} icmp.type eq echo-reply counter ACCEPT rule ${matcher} eq ${VETH_NS} icmp.type eq echo-reply counter ACCEPT"
        expect_rule_1 ${NS_IP_ADDR}
    done
done

# Forwarded packets have both: echo requests to the second namespace are
# received on ${VETH_NS} and sent on ${FWD_IN}. Rule 0 swaps the interfaces.
${FROM_NS} ${BFCLI} ruleset set --from-str "chain c BF_HOOK_NF_FORWARD{priorities=101-102} ACCEPT rule meta.iif eq ${FWD_IN} meta.oif eq ${VETH_NS} icmp.type eq echo-request counter ACCEPT rule meta.iif eq ${VETH_NS} meta.oif eq ${FWD_IN} icmp.type eq echo-request counter ACCEPT"
expect_rule_1 ${FWD_OUT_IP_ADDR}

# A negated matcher skips the interface it names
${FROM_NS} ${BFCLI} ruleset set --from-str "chain c BF_HOOK_NF_FORWARD{priorities=101-102} ACCEPT rule meta.oif not ${FWD_IN} icmp.type eq echo-request counter ACCEPT rule meta.iif not ${FWD_IN} icmp.type eq echo-request counter ACCEPT"
expect_rule_1 ${FWD_OUT_IP_ADDR}

# meta.iface matches the input interface on NF_FORWARD
${FROM_NS} ${BFCLI} ruleset set --from-str "chain c BF_HOOK_NF_FORWARD{priorities=101-102} ACCEPT rule meta.iface eq ${FWD_IN} icmp.type eq echo-request counter ACCEPT rule meta.iface eq ${VETH_NS} icmp.type eq echo-request counter ACCEPT"
expect_rule_1 ${FWD_OUT_IP_ADDR}
