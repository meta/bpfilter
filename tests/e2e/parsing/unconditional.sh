#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule DROP"

(! ${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule counter")

# A chain without hook options must not leave the lexer in the hook options
# state, where ',' is ignored: the log headers list has to parse.
${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule log link,internet DROP"
${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule log link,internet,transport counter DROP"
${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP{ifindex=1} ACCEPT rule log link,internet DROP"

# Hook option syntax is not valid after the chain policy.
(! ${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT } rule DROP")
(! ${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule counter } DROP")
