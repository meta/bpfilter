#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule DROP"

(! ${BFCLI} ruleset set --dry-run --from-str \
    "chain xdp BF_HOOK_XDP ACCEPT rule counter")
