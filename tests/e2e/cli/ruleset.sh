#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

${FROM_NS} ${BFCLI} ruleset set --from-str "chain ruleset_set_xdp_0 BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT chain ruleset_set_xdp_1 BF_HOOK_XDP DROP chain ruleset_set_tc_0 BF_HOOK_NF_LOCAL_IN{family=inet4,priority=103} ACCEPT"
${FROM_NS} ${BFCLI} chain flush --name ruleset_set_xdp_0
${FROM_NS} ${BFCLI} ruleset get
${FROM_NS} ${BFCLI} ruleset set --from-str "chain ruleset_set_xdp_0 BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT chain ruleset_set_xdp_1 BF_HOOK_XDP DROP chain ruleset_set_tc_0 BF_HOOK_NF_LOCAL_IN{family=inet4,priority=103} ACCEPT"
${FROM_NS} ${BFCLI} ruleset flush

# A caller in a user namespace can create chains with a BPF token, but cannot
# reopen them by ID. If the second chain fails, rollback must use the handles
# that published the first chain and leave no pin behind.
if bpftool btf dump file /sys/kernel/btf/vmlinux format raw | grep -q prog_token_fd; then
    TOKEN_BPFFS=${WORKDIR}/token_bpf
    TOKEN_SOCKET=${WORKDIR}/token.socket

    mkdir ${TOKEN_BPFFS}
    ${FROM_NS} setuserns out --socket ${TOKEN_SOCKET} &
    SETUSERNS_PID=$!
    ${FROM_NS} unshare --user --map-root-user --mount --keep-caps bash -c "
        set -eux
        setuserns in --socket ${TOKEN_SOCKET} --bpffs-mount-path ${TOKEN_BPFFS}
        if TOKEN_OUTPUT=\$(bfcli --with-bpf-token --bpffs-path ${TOKEN_BPFFS} \
            ruleset set --from-str \
                'chain token_first BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT \
                 chain token_second BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT' \
            2>&1); then
            exit 1
        fi
        echo \"\${TOKEN_OUTPUT}\" | grep -q \"failed to set chain 'token_second'\"
        test ! -e ${TOKEN_BPFFS}/bpfilter/token_first
        test ! -e ${TOKEN_BPFFS}/bpfilter/token_second
    "
    wait ${SETUSERNS_PID}
fi
