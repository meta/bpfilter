#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq lo counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 1 counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 01 counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 4294967294 counter DROP"

(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 0x10 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq -1 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 42949672941 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq -2147483646 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq -1 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq -100 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq 0 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq noiface counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain xdp BF_HOOK_XDP ACCEPT rule meta.iface eq iface_name_is_too_long counter DROP")

# meta.iface is deprecated, meta.iif and meta.oif are not
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iface eq lo counter DROP" 2>&1 | grep -q "meta.iface is deprecated, use meta.iif or meta.oif instead"
(! ${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_NF_FORWARD ACCEPT rule meta.iif eq lo meta.oif eq lo counter DROP" 2>&1 | grep -q "deprecated")

# meta.iif and meta.oif take the same payload as meta.iface
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iif eq lo counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iif 1 counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iif not lo counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_TC_EGRESS ACCEPT rule meta.oif eq lo counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_TC_EGRESS ACCEPT rule meta.oif 1 counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_TC_EGRESS ACCEPT rule meta.oif not lo counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_NF_FORWARD ACCEPT rule meta.iif eq lo meta.oif eq lo counter DROP"

(! ${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iif eq 0 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_XDP ACCEPT rule meta.iif eq noiface counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_TC_EGRESS ACCEPT rule meta.oif eq 0 counter DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain c BF_HOOK_TC_EGRESS ACCEPT rule meta.oif eq noiface counter DROP")

# meta.iif is rejected on egress hooks, meta.oif on ingress hooks
for hook in BF_HOOK_XDP BF_HOOK_TC_INGRESS BF_HOOK_NF_PRE_ROUTING BF_HOOK_NF_LOCAL_IN BF_HOOK_CGROUP_SKB_INGRESS; do
    ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.iif eq lo counter DROP"
    (! ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.oif eq lo counter DROP")
done
for hook in BF_HOOK_TC_EGRESS BF_HOOK_NF_LOCAL_OUT BF_HOOK_NF_POST_ROUTING BF_HOOK_CGROUP_SKB_EGRESS; do
    ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.oif eq lo counter DROP"
    (! ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.iif eq lo counter DROP")
done
for hook in BF_HOOK_CGROUP_SOCK_ADDR_CONNECT4 BF_HOOK_CGROUP_SOCK_ADDR_CONNECT6 BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG4 BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG6; do
    (! ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.iif eq lo counter DROP")
    (! ${BFCLI} ruleset set --dry-run --from-str "chain c ${hook} ACCEPT rule meta.oif eq lo counter DROP")
done
