#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# Confirm connectivity and populate neighbor entries before testing DROP.
ping -c 1 -W 0.1 ${NS_IP_ADDR}

# Set-map, logging and counter fixups resolve when later rules are unreachable.
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain c BF_HOOK_XDP{ifindex=${NS_IFINDEX}} NEXT \
     set s (ip4.daddr) in {} \
     rule meta.l3_proto not ipv4 NEXT \
     rule (ip4.daddr) in s counter DROP \
     rule (tcp.dport) not in {} (ip4.saddr) in { ${HOST_IP_ADDR} } NEXT \
     rule counter CONTINUE \
     rule counter log DROP \
     rule counter CONTINUE"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
test "$(get_counter c 3)" -gt 0
test "$(get_counter c 4)" -gt 0
test "$(get_counter c 5)" = "0"
# Counter 6 belongs to the chain policy, after the six rules.
test "$(get_counter c 6)" = "0"

# Adding a condition to DROP makes later rules and the policy reachable.
${FROM_NS} ${BFCLI} chain update --from-str \
    "chain c BF_HOOK_XDP{ifindex=${NS_IFINDEX}} NEXT \
     set s (ip4.daddr) in {} \
     rule meta.l3_proto not ipv4 NEXT \
     rule (ip4.daddr) in s counter DROP \
     rule (tcp.dport) not in {} (ip4.saddr) in { ${HOST_IP_ADDR} } NEXT \
     rule counter CONTINUE \
     rule ip4.proto tcp counter log DROP \
     rule counter CONTINUE"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
test "$(get_counter c 5)" -gt 0
test "$(get_counter c 6)" -gt 0

# These matchers always match the IPv4 ping.
for matcher in '(ip4.saddr) not in {}' 'meta.probability eq 100%' \
    'meta.probability not eq 0%'; do
    ${FROM_NS} ${BFCLI} chain set --from-str \
        "chain c BF_HOOK_XDP{ifindex=${NS_IFINDEX}} NEXT \
         rule meta.l3_proto not ipv4 NEXT \
         rule $matcher counter DROP \
         rule NEXT"
    (! ping -c 1 -W 0.1 ${NS_IP_ADDR})
done

# Load a terminal rule and a later rule on each remaining hook family.
for hook in BF_HOOK_TC_INGRESS BF_HOOK_NF_LOCAL_IN \
    BF_HOOK_CGROUP_SKB_INGRESS BF_HOOK_CGROUP_SOCK_ADDR_CONNECT4; do
    ${FROM_NS} ${BFCLI} chain load --from-str \
        "chain test_${hook} $hook ACCEPT rule counter DROP rule counter CONTINUE"
done

${FROM_NS} ${BFCLI} ruleset flush
