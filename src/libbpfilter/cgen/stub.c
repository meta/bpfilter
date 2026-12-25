/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "cgen/stub.h"

#include <linux/bpf.h>
#include <linux/bpf_common.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h> // NOLINT
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <endian.h>
#include <stddef.h>
#include <stdint.h>

#include <bpfilter/btf.h>
#include <bpfilter/ctx.h>
#include <bpfilter/elfstub.h>
#include <bpfilter/flavor.h>
#include <bpfilter/helper.h>
#include <bpfilter/matcher.h>
#include <bpfilter/verdict.h>

#include "cgen/codegen.h"
#include "cgen/jmp.h"
#include "cgen/printer.h"
#include "cgen/swich.h"
#include "filter.h"

#define _BF_LOW_EH_BITMASK                                                     \
    (BF_FLAGS(IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_FRAGMENT, IPPROTO_ESP, \
              IPPROTO_AH, IPPROTO_DSTOPTS))

#define _BF_IPV4_FRAG_OFFSET_MASK 0x1fffU
#define _BF_IPV4_MORE_FRAGMENTS 0x2000U

/**
 * @brief Emit a conditional parser error exit.
 *
 * When the success jump is taken, parsing continues. Otherwise, the program
 * increments the error counter, prints the diagnostic in verbose BPF mode,
 * and exits with the hook's drop verdict.
 *
 * @param program Program to emit instructions into. Must not be NULL.
 * @param success_jump Conditional jump taken when parsing succeeds.
 * @param message Diagnostic to print in verbose BPF mode, or NULL.
 * @return 0 on success, or a negative errno value on error.
 */
static int bf_stub_drop_error_unless(struct bf_codegen *program,
                                     struct bpf_insn success_jump,
                                     const char *message)
{
    _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(program, success_jump);
    int ret_code;
    int r;

    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
    EMIT_LOAD_COUNTERS_FD_FIXUP(program, BPF_REG_2);
    EMIT(program,
         BPF_MOV32_IMM(BPF_REG_3, bf_codegen_error_counter_idx(program)));
    EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_UPDATE_COUNTERS);

    if (message && bf_ctx_is_verbose(BF_VERBOSE_BPF))
        EMIT_PRINT(program, message);

    r = program->runtime.ops->get_verdict(BF_VERDICT_DROP, &ret_code);
    if (r)
        return r;

    EMIT(program, BPF_MOV64_IMM(BPF_REG_0, ret_code));
    EMIT(program, BPF_EXIT_INSN());

    return 0;
}

static int _bf_stub_require_ip_offload(struct bf_codegen *program)
{
    if (program->flavor == BF_FLAVOR_XDP) {
        int offset;

        // The kernel sets net_device.xdp_prog only for generic XDP.
        EMIT(program,
             BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10, BF_PROG_CTX_OFF(arg)));
        EMIT_KFUNC_CALL(program, "bpf_cast_to_kern_ctx");
        if ((offset = bf_btf_get_field_off("xdp_buff", "rxq")) < 0)
            return offset;
        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, offset));
        if ((offset = bf_btf_get_field_off("xdp_rxq_info", "dev")) < 0)
            return offset;
        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_1, offset));
        if ((offset = bf_btf_get_field_off("net_device", "xdp_prog")) < 0)
            return offset;
        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_1, offset));

        return bf_stub_drop_error_unless(program,
                                         BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, 0),
                                         "zero IP length in driver-mode XDP");
    }

    // TC and cgroup skb expose gso_size directly in the BPF context.
    if (program->flavor != BF_FLAVOR_TC &&
        program->flavor != BF_FLAVOR_CGROUP_SKB)
        return 0;

    EMIT(program,
         BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10, BF_PROG_CTX_OFF(arg)));
    EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_1,
                              offsetof(struct __sk_buff, gso_size)));

    return bf_stub_drop_error_unless(
        program, BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, 0),
        "packet with zero IP length lacks GSO metadata");
}

static int _bf_stub_dynptr_size(struct bf_codegen *program)
{
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_size");

    return 0;
}

/**
 * Generate stub to create a dynptr.
 *
 * @param program Program to generate the stub for. Must not be NULL.
 * @param arg_reg Register where the first argument to the dynptr creation
 *        function is located (SKB or xdp_md structure).
 * @param kfunc Name of the kfunc to use to create the dynamic pointer.
 * @return 0 on success, or negative errno value on error.
 */
static int _bf_stub_make_ctx_dynptr(struct bf_codegen *program, int arg_reg,
                                    const char *kfunc)
{
    assert(program);
    assert(kfunc);

    // Call bpf_dynptr_from_xxx()
    if (arg_reg != BPF_REG_1)
        EMIT(program, BPF_MOV64_IMM(BPF_REG_1, arg_reg));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_2, 0));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(dynptr)));
    EMIT_KFUNC_CALL(program, kfunc);

    return bf_stub_drop_error_unless(program,
                                     BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0),
                                     "failed to create a new dynamic pointer");
}

int bf_stub_make_ctx_xdp_dynptr(struct bf_codegen *program, int md_reg)
{
    assert(program);

    return _bf_stub_make_ctx_dynptr(program, md_reg, "bpf_dynptr_from_xdp");
}

int bf_stub_make_ctx_skb_dynptr(struct bf_codegen *program, int skb_reg)
{
    assert(program);

    return _bf_stub_make_ctx_dynptr(program, skb_reg, "bpf_dynptr_from_skb");
}

int bf_stub_parse_l2_ethhdr(struct bf_codegen *program)
{
    struct bf_jmpctx ipv4;
    struct bf_jmpctx ipv6;
    int r;

    assert(program);

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_2, 0));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l2)));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_4, sizeof(struct ethhdr)));

    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l2_size)));

    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    r = bf_stub_drop_error_unless(program,
                                  BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0),
                                  "failed to create L2 dynamic pointer slice");
    if (r)
        return r;

    // Store the L2 header address into the runtime context
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l2_hdr)));

    // Store the L3 protocol ID in r7
    EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_7, BPF_REG_0,
                              offsetof(struct ethhdr, h_proto)));

    // Set bf_runtime.l3_offset
    EMIT(program, BPF_ST_MEM(BPF_W, BPF_REG_10, BF_PROG_CTX_OFF(l3_offset),
                             sizeof(struct ethhdr)));

    // Send untagged IP directly to L3 parsing.
    ipv4 = bf_jmpctx_get(program,
                         BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IP), 0));
    ipv6 = bf_jmpctx_get(
        program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IPV6), 0));

    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
    EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_PARSE_L2);

    r = bf_stub_drop_error_unless(
        program, BPF_JMP32_IMM(BPF_JNE, BPF_REG_0, -1, 0), NULL);
    if (r)
        return r;

    EMIT(program, BPF_MOV32_REG(BPF_REG_7, BPF_REG_0));
    bf_jmpctx_cleanup(&ipv4);
    bf_jmpctx_cleanup(&ipv6);

    return 0;
}

int bf_stub_parse_l3_hdr(struct bf_codegen *program)
{
    _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_default();
    int r;

    assert(program);

    EMIT(program,
         BPF_ST_MEM(BPF_H, BPF_REG_10, BF_PROG_CTX_OFF(frag_offset), 0));

    /* Keep the EtherType in r7 for meta.l3_proto. A zero size in r4 skips
     * the header read when the EtherType is neither IPv4 nor IPv6.
     *
     * Non-IP packets also reset l4_offset and ip_payload_end: both are only
     * written by the IPv4/IPv6 parsers below, and the verifier (Linux 6.6+)
     * tracks the stack slots initialized on each path merged after the switch.
     * Zeroing them here is a no-op for IPv4/IPv6, which overwrite them. */
    {
        _clean_bf_swich_ struct bf_swich swich =
            bf_swich_get(program, BPF_REG_7);

        EMIT_SWICH_OPTION(&swich, htobe16(ETH_P_IP),
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct iphdr)));
        EMIT_SWICH_OPTION(&swich, htobe16(ETH_P_IPV6),
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct ipv6hdr)));
        EMIT_SWICH_DEFAULT(
            &swich, BPF_MOV64_IMM(BPF_REG_4, 0),
            BPF_ST_MEM(BPF_DW, BPF_REG_10, BF_PROG_CTX_OFF(l3_hdr), 0),
            BPF_ST_MEM(BPF_W, BPF_REG_10, BF_PROG_CTX_OFF(l4_offset), 0),
            BPF_ST_MEM(BPF_W, BPF_REG_10, BF_PROG_CTX_OFF(ip_payload_end), 0));

        r = bf_swich_generate(&swich);
        if (r)
            return r;
    }
    _ = bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_4, 0, 0));

    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l3_size)));

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program,
         BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, BF_PROG_CTX_OFF(l3_offset)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l2)));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    r = bf_stub_drop_error_unless(program,
                                  BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0),
                                  "failed to create L3 dynamic pointer slice");
    if (r)
        return r;

    // Store the L3 header address into the runtime context
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l3_hdr)));

    /* Unsupported L3 protocols have been filtered out at the beginning of this
     * function and would jump over the block below, so there is no need to
     * worry about them here. */
    {
        // IPv4
        _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7, htobe16(ETH_P_IP), 0));

        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_0, 0));
        EMIT(program, BPF_ALU64_IMM(BPF_AND, BPF_REG_1, 0x0f));

        // IHL counts 32-bit words and must include the fixed IPv4 header.
        r = bf_stub_drop_error_unless(
            program,
            BPF_JMP_IMM(BPF_JGE, BPF_REG_1, sizeof(struct iphdr) / 4, 0),
            "IPv4 IHL is smaller than the fixed header");
        if (r)
            return r;

        EMIT(program, BPF_ALU64_IMM(BPF_LSH, BPF_REG_1, 2));
        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_offset)));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_2));

        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1,
                                  BF_PROG_CTX_OFF(l4_offset)));
        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_8, BPF_REG_0,
                                  offsetof(struct iphdr, protocol)));

        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_1, BPF_REG_0,
                                  offsetof(struct iphdr, frag_off)));
        EMIT(program, BPF_ALU64_IMM(BPF_AND, BPF_REG_1,
                                    htobe16(_BF_IPV4_FRAG_OFFSET_MASK)));
        EMIT(program, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_1,
                                  BF_PROG_CTX_OFF(frag_offset)));

        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_4, BPF_REG_0,
                                  offsetof(struct iphdr, tot_len)));
        EMIT(program, BPF_ENDIAN(BPF_TO_BE, BPF_REG_4, 16));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_4, BPF_REG_2));
        {
            _clean_bf_jmpctx_ struct bf_jmpctx nonzero = bf_jmpctx_get(
                program, BPF_JMP_REG(BPF_JNE, BPF_REG_4, BPF_REG_2, 0));

            EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_3, BPF_REG_0,
                                      offsetof(struct iphdr, frag_off)));
            EMIT(program, BPF_ALU32_IMM(BPF_AND, BPF_REG_3,
                                        htobe16(_BF_IPV4_FRAG_OFFSET_MASK |
                                                _BF_IPV4_MORE_FRAGMENTS)));
            r = bf_stub_drop_error_unless(
                program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_3, 0, 0),
                "IPv4 Total Length is zero on a fragment");
            if (r)
                return r;

            r = _bf_stub_require_ip_offload(program);
            if (r)
                return r;
            r = _bf_stub_dynptr_size(program);
            if (r)
                return r;

            EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                      BF_PROG_CTX_OFF(l3_offset)));
            EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, UINT16_MAX));
            r = bf_stub_drop_error_unless(
                program, BPF_JMP_REG(BPF_JGT, BPF_REG_0, BPF_REG_2, 0),
                "IPv4 Total Length is zero on a short packet");
            if (r)
                return r;

            EMIT(program, BPF_MOV32_REG(BPF_REG_4, BPF_REG_0));
        }

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l4_offset)));
        r = bf_stub_drop_error_unless(
            program, BPF_JMP_REG(BPF_JGE, BPF_REG_4, BPF_REG_1, 0),
            "IPv4 header exceeds Total Length");
        if (r)
            return r;
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4,
                                  BF_PROG_CTX_OFF(ip_payload_end)));
    }

    {
        // IPv6
        struct bf_jmpctx tcpjmp, udpjmp, noehjmp;
        struct bpf_insn ld64[2] = {BPF_LD_IMM64(BPF_REG_2, _BF_LOW_EH_BITMASK)};
        _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7, htobe16(ETH_P_IPV6), 0));

        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_8, BPF_REG_0,
                                  offsetof(struct ipv6hdr, nexthdr)));

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_offset)));
        EMIT(program,
             BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, sizeof(struct ipv6hdr)));
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_2,
                                  BF_PROG_CTX_OFF(l4_offset)));
        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_3, BPF_REG_0,
                                  offsetof(struct ipv6hdr, payload_len)));
        EMIT(program, BPF_ENDIAN(BPF_TO_BE, BPF_REG_3, 16));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_2, BPF_REG_3));

        // A zero length may indicate a jumbogram or a BIG TCP packet.
        {
            _clean_bf_jmpctx_ struct bf_jmpctx nonzero =
                bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JNE, BPF_REG_3, 0, 0));
            _clean_bf_jmpctx_ struct bf_jmpctx empty = bf_jmpctx_get(
                program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_NONE, 0));

            {
                // The IPv6 stub validates the Jumbo Payload option separately.
                _clean_bf_jmpctx_ struct bf_jmpctx hop =
                    bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8,
                                                       IPPROTO_HOPOPTS, 0));

                r = _bf_stub_require_ip_offload(program);
                if (r)
                    return r;
            }

            r = _bf_stub_dynptr_size(program);
            if (r)
                return r;

            EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                      BF_PROG_CTX_OFF(l4_offset)));
            EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, UINT16_MAX));
            r = bf_stub_drop_error_unless(
                program, BPF_JMP_REG(BPF_JGT, BPF_REG_0, BPF_REG_2, 0),
                "IPv6 Payload Length is zero on a short packet");
            if (r)
                return r;
            EMIT(program, BPF_MOV32_REG(BPF_REG_2, BPF_REG_0));
        }
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_2,
                                  BF_PROG_CTX_OFF(ip_payload_end)));

        /* Fast path for TCP and UDP: quickly recognize the most used protocol
         * to process them as fast as possible. */
        tcpjmp = bf_jmpctx_get(program,
                               BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_TCP, 0));
        udpjmp = bf_jmpctx_get(program,
                               BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_UDP, 0));

        /* For all the EH protocol numbers <64, use a bitmask:
         *
         * Pseudo-code:
         * - r3 = 1 << r8 (nexthdr)
         * - r3 = r3 & mask
         * - if r3 != 0: go to slow path (EH present) */
        EMIT(program, ld64[0]);
        EMIT(program, ld64[1]);
        EMIT(program, BPF_JMP_IMM(BPF_JGE, BPF_REG_8, 64, 4));
        EMIT(program, BPF_MOV64_IMM(BPF_REG_3, 1));
        EMIT(program, BPF_ALU64_REG(BPF_LSH, BPF_REG_3, BPF_REG_8));
        EMIT(program, BPF_ALU64_REG(BPF_AND, BPF_REG_3, BPF_REG_2));
        EMIT(program, BPF_JMP_IMM(BPF_JNE, BPF_REG_3, 0, 4));

        // EH with protocol numbers >64 are processed individually.
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_MH, 3));
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, BF_IPPROTO_HIP, 2));
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, BF_IPPROTO_SHIM6, 1));

        // If no EH matched, nexthdr is L4, skip EH processing
        noehjmp = bf_jmpctx_get(program, BPF_JMP_A(0));

        // Process EH
        EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
        EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
        EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_PARSE_IPV6);

        r = bf_stub_drop_error_unless(program,
                                      BPF_JMP32_IMM(BPF_JNE, BPF_REG_0, -1, 0),
                                      "failed to parse IPv6 extension headers");
        if (r)
            return r;

        EMIT(program, BPF_MOV64_REG(BPF_REG_8, BPF_REG_0));

        bf_jmpctx_cleanup(&tcpjmp);
        bf_jmpctx_cleanup(&udpjmp);
        bf_jmpctx_cleanup(&noehjmp);
    }

    return 0;
}

int bf_stub_parse_l4_hdr(struct bf_codegen *program)
{
    _clean_bf_jmpctx_ struct bf_jmpctx no_header = bf_jmpctx_default();
    int r;

    assert(program);

    // Keep the packet's protocol ID in r8 for protocol matchers.
    {
        _clean_bf_swich_ struct bf_swich swich =
            bf_swich_get(program, BPF_REG_8);

        EMIT_SWICH_OPTION(&swich, IPPROTO_TCP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct tcphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_UDP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct udphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_ICMP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct icmphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_ICMPV6,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct icmp6hdr)));
        EMIT_SWICH_DEFAULT(&swich, BPF_MOV64_IMM(BPF_REG_4, 0));

        r = bf_swich_generate(&swich);
        if (r)
            return r;
    }
    // Only the first fragment can contain the transport header.
    EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_1, BPF_REG_10,
                              BF_PROG_CTX_OFF(frag_offset)));
    EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 1));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_4, 0));
    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l4_size)));
    EMIT(program, BPF_ST_MEM(BPF_DW, BPF_REG_10, BF_PROG_CTX_OFF(l4_hdr), 0));
    no_header = bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_4, 0, 0));

    EMIT(program,
         BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, BF_PROG_CTX_OFF(l4_offset)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_2));
    EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_4));
    EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10,
                              BF_PROG_CTX_OFF(ip_payload_end)));
    r = bf_stub_drop_error_unless(program,
                                  BPF_JMP_REG(BPF_JLE, BPF_REG_1, BPF_REG_3, 0),
                                  "L4 header exceeds the declared IP length");
    if (r)
        return r;

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l4)));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    r = bf_stub_drop_error_unless(program,
                                  BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0),
                                  "failed to create L4 dynamic pointer slice");
    if (r)
        return r;

    // Store the L4 header address into the runtime context.
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l4_hdr)));

    return 0;
}

int bf_stub_rule_check_protocol(struct bf_codegen *program,
                                const struct bf_matcher_meta *meta)
{
    assert(program);
    assert(meta);

    switch (meta->layer) {
    case BF_MATCHER_LAYER_3:
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7,
                                 htobe16((uint16_t)meta->hdr_id), 0));
        break;
    case BF_MATCHER_LAYER_4:
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_8, (uint8_t)meta->hdr_id, 0));
        break;
    default:
        return bf_err_r(-EINVAL, "rule can't check for layer ID %d",
                        meta->layer);
    }

    return 0;
}

int bf_stub_load_header(struct bf_codegen *program, enum bf_matcher_layer layer,
                        int reg)
{
    assert(program);

    switch (layer) {
    case BF_MATCHER_LAYER_3:
        EMIT(program,
             BPF_LDX_MEM(BPF_DW, reg, BPF_REG_10, BF_PROG_CTX_OFF(l3_hdr)));
        break;
    case BF_MATCHER_LAYER_4:
        EMIT(program,
             BPF_LDX_MEM(BPF_DW, reg, BPF_REG_10, BF_PROG_CTX_OFF(l4_hdr)));
        break;
    default:
        return bf_err_r(-EINVAL,
                        "layer ID %d is not a valid layer to load header for",
                        layer);
    }

    EMIT_FIXUP_JMP_NEXT_RULE(program, BPF_JMP_IMM(BPF_JEQ, reg, 0, 0));

    return 0;
}

int bf_stub_load(struct bf_codegen *program, size_t src_offset, size_t size,
                 int dst_offset)
{
    size_t src_off = src_offset;
    int dst_off = dst_offset;
    size_t remaining_size = size;

    assert(program);

    while (remaining_size) {
        int bpf_size = BPF_B;
        size_t copy_bytes = 1;

        if (BF_ALIGNED_64(src_off) && BF_ALIGNED_64(dst_off) &&
            remaining_size >= 8) {
            bpf_size = BPF_DW;
            copy_bytes = 8;
        } else if (BF_ALIGNED_32(src_off) && BF_ALIGNED_32(dst_off) &&
                   remaining_size >= 4) {
            bpf_size = BPF_W;
            copy_bytes = 4;
        } else if (BF_ALIGNED_16(src_off) && BF_ALIGNED_16(dst_off) &&
                   remaining_size >= 2) {
            bpf_size = BPF_H;
            copy_bytes = 2;
        }

        EMIT(program, BPF_LDX_MEM(bpf_size, BPF_REG_1, BPF_REG_6, src_off));
        EMIT(program, BPF_STX_MEM(bpf_size, BPF_REG_10, BPF_REG_1, dst_off));

        remaining_size -= copy_bytes;
        src_off += copy_bytes;
        dst_off += (int)copy_bytes;
    }

    return 0;
}

int bf_stub_store(struct bf_codegen *program, int reg, size_t size,
                  int dst_offset)
{
    int dst_off = dst_offset;
    size_t remaining_size = size;

    assert(program);

    if (size > 8)
        return bf_err_r(-E2BIG, "bf_stub_store copies at most 8 bytes");

    while (remaining_size) {
        int bpf_size = BPF_B;
        size_t copy_bytes = 1;

        if (BF_ALIGNED_64(dst_off) && remaining_size >= 8) {
            bpf_size = BPF_DW;
            copy_bytes = 8;
        } else if (BF_ALIGNED_32(dst_off) && remaining_size >= 4) {
            bpf_size = BPF_W;
            copy_bytes = 4;
        } else if (BF_ALIGNED_16(dst_off) && remaining_size >= 2) {
            bpf_size = BPF_H;
            copy_bytes = 2;
        }

        EMIT(program, BPF_STX_MEM(bpf_size, BPF_REG_10, reg, dst_off));

        remaining_size -= copy_bytes;
        dst_off += (int)copy_bytes;

        if (remaining_size)
            EMIT(program, BPF_ALU64_IMM(BPF_RSH, reg, copy_bytes * 8));
    }

    return 0;
}

int bf_stub_stx_payload(struct bf_codegen *program,
                        const struct bf_matcher_meta *meta, size_t offset)
{
    assert(program);
    assert(meta);

    return bf_stub_load(program, meta->hdr_payload_offset,
                        meta->hdr_payload_size, BF_PROG_SCR_OFF(offset));
}
