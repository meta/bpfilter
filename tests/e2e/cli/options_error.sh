#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

(! ${BFCLI} ruleset set --from-str "" --from-file "")
(! ${BFCLI} ruleset set)

(! ${BFCLI} chain set --from-str "" --from-file "")
(! ${BFCLI} chain set)

(! ${BFCLI} chain get)

(! ${BFCLI} chain logs)

(! ${BFCLI} chain load --from-str "" --from-file "")
(! ${BFCLI} chain load)

(! ${BFCLI} chain attach)

(! ${BFCLI} chain attach --from-str "" --from-file "")
(! ${BFCLI} chain attach)

(! ${BFCLI} chain flush)

# update-set needs a --set-name before --add/--remove, and a --set-name needs
# at least one of them.
(! ${BFCLI} chain update-set --name dummy --add 10.0.0.1)
(! ${BFCLI} chain update-set --name dummy --remove 10.0.0.1)
(! ${BFCLI} chain update-set --name dummy --set-name blocked)
(! ${BFCLI} chain update-set --name dummy --set-name "" --add 10.0.0.1)
