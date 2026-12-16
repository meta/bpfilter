#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

# Disallow duplicated hook options
(! ${BFCLI} ruleset set --dry-run --from-str "chain ifindex BF_HOOK_XDP{ifindex=2,ifindex=3} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain cgpath BF_HOOK_CGROUP_SKB_INGRESS{cgpath=/sys/fs/cgroup,cgpath=/sys/fs/cgroup} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain family BF_HOOK_NF_LOCAL_IN{family=inet4,family=inet6} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priorities BF_HOOK_NF_LOCAL_IN{priorities=1-2,priorities=3-4} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{iface=lo,iface=lo} ACCEPT")

# iface= takes an interface name or index, and can't be used with ifindex=
${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{iface=lo} ACCEPT"
${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_TC_INGRESS{iface=1} ACCEPT"
output=$(${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{iface=bf_no_such_if} ACCEPT" 2>&1) && exit 1
echo "${output}" | grep -q "iface=bf_no_such_if: no such interface"
(! ${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{iface=-18446744073709551615} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{ifindex=1,iface=lo} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_XDP{iface=lo,ifindex=1} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain iface BF_HOOK_NF_LOCAL_IN{priorities=1-2,iface=lo} ACCEPT")

# ifindex= is deprecated, but still accepted
output=$(${BFCLI} ruleset set --dry-run --from-str "chain ifindex BF_HOOK_XDP{ifindex=1} ACCEPT" 2>&1)
echo "${output}" | grep -q "ifindex= hook option is deprecated"
