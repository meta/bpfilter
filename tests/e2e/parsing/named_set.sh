#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

for name in Set_012-abc 0 _ -; do
    ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
        set ${name} (ip4.saddr) in { 192.168.1.1 }
        rule (ip4.saddr) in ${name} ACCEPT"
done

# Set names must be unique within a chain, including unreferenced sets.
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set duplicate (ip4.saddr) in { 192.168.1.1 }
    set duplicate (ip4.saddr) in { 192.168.1.2 }")

# The same name can be used independently in different chains.
${BFCLI} ruleset set --dry-run --from-str "chain first BF_HOOK_XDP ACCEPT
    set shared (ip4.saddr) in { 192.168.1.1 }
    rule (ip4.saddr) in shared ACCEPT
    chain second BF_HOOK_XDP ACCEPT
    set shared (ip4.saddr) in { 192.168.1.2 }
    rule (ip4.saddr) in shared DROP"

for name in name.with.dot name/slash name:colon @name 'café' \
    @anon:0123456789abcdef @anon:invalid; do
    (! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
        set ${name} (ip4.saddr) in { 192.168.1.1 }
        rule (ip4.saddr) in ${name} ACCEPT")
    (! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
        set myset (ip4.saddr) in { 192.168.1.1 }
        rule (ip4.saddr) in ${name} ACCEPT")
done

${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in {
        192.168.1.1;
        192.168.1.2
    }
    rule
        (ip4.saddr) in myset
        counter
        ACCEPT
"
${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr, ip4.proto) in {
        192.168.1.1, tcp;
        192.168.1.2, udp
    }
    rule
        (ip4.saddr, ip4.proto) in myset
        counter
        ACCEPT
"
${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in {
        192.168.1.1;
        192.168.1.2
    }
    rule
        (ip4.saddr) not in myset
        counter
        ACCEPT
"

(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT set myset (ip4.saddr) eq { 192.168.1.1 }")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT set myset (ip4.saddr, meta.ifindex) in { 192.168.1.1 }")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT set myset (ip4.saddr, ip4.proto) in { 192.168.1.1 }")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in { 192.168.1.1 }
    rule (ip4.daddr) in myset
")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in { 192.168.1.1 }
    rule (ip4.daddr) in my_set
")

# A named set reference must not leave the lexer in the set state, where 'in'
# is an operator: the next chain can be called 'in'.
${BFCLI} ruleset set --dry-run --from-str "chain first BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in { 192.168.1.1 }
    rule (ip4.saddr) in myset ACCEPT
    chain in BF_HOOK_XDP ACCEPT
    rule DROP"
