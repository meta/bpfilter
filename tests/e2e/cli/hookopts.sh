#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

# Disallow duplicated hook options
(! ${BFCLI} ruleset set --dry-run --from-str "chain ifindex BF_HOOK_XDP{ifindex=2,ifindex=3} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain cgpath BF_HOOK_CGROUP_SKB_INGRESS{cgpath=/sys/fs/cgroup,cgpath=/sys/fs/cgroup} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain family BF_HOOK_NF_LOCAL_IN{family=inet4,family=inet6} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_NF_LOCAL_IN{priority=1,priority=3} ACCEPT")

# The Netfilter priority is a positive integer smaller than INT_MAX
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_NF_LOCAL_IN{priority=1-2} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_NF_LOCAL_IN{priority=0} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_NF_LOCAL_IN{priority=-18446744073709551615} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_NF_LOCAL_IN{priority=2147483647} ACCEPT")
(! ${BFCLI} ruleset set --dry-run --from-str "chain priority BF_HOOK_XDP{ifindex=2,priority=1} ACCEPT")
