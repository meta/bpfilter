/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#include "cgen/matcher/meta.h"

#include <linux/bpf.h>
#include <linux/bpf_common.h>
#include <linux/if_ether.h>
#include <linux/in.h> // NOLINT

#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <bpfilter/elfstub.h>
#include <bpfilter/logger.h>
#include <bpfilter/matcher.h>

#include "cgen/codegen.h"
#include "cgen/jmp.h"
#include "cgen/matcher/cmp.h"
#include "cgen/runtime.h"
#include "cgen/stub.h"
#include "filter.h"

/** Maximum number of chunks needed to compare 64 bytes, 8 bytes at a time. */
#define _BF_META_BYTES_MAX_CHUNKS 10

/** @todo Add support for input and output interface filtering based on the
 * program's hook. */
static int _bf_matcher_generate_meta_iface(struct bf_codegen *program,
                                           const struct bf_matcher *matcher)
{
    EMIT(program,
         BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10, BF_PROG_CTX_OFF(ifindex)));
    EMIT_FIXUP_JMP_NEXT_RULE(
        program, BPF_JMP_IMM(bf_cmp_get_jmp_ins(matcher), BPF_REG_1,
                             *(uint32_t *)bf_matcher_payload(matcher), 0));

    return 0;
}

static int
_bf_matcher_generate_meta_probability(struct bf_codegen *program,
                                      const struct bf_matcher *matcher)
{
    const float proba = *(const float *)bf_matcher_payload(matcher);
    const bool negate = bf_matcher_get_negate(matcher);
    uint32_t threshold;

    if ((negate && proba == 0.0F) || (!negate && proba == 100.0F))
        return 0;

    threshold = (uint32_t)((double)UINT32_MAX * (proba / 100.0));
    EMIT(program, BPF_EMIT_CALL(BPF_FUNC_get_prandom_u32));

    /* Compare with a 32-bit jump: struct bpf_insn.imm is signed, and the
     * 64-bit BPF_JMP class sign-extends it before the comparison. Any
     * threshold above INT32_MAX (every probability above 50%) would then
     * compare r0 against 0xffffffff80000000 or more and never jump, so the
     * rule would match 100% of the packets (and 0% when negated). BPF_JMP32
     * compares the low 32 bits unsigned, which is what bpf_get_prandom_u32()
     * returns. Same approach as meta.flow_probability below. */
    if (negate) {
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP32_IMM(BPF_JLE, BPF_REG_0, threshold, 0));
    } else {
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP32_IMM(BPF_JGT, BPF_REG_0, threshold, 0));
    }

    return 0;
}

static int
_bf_matcher_generate_meta_flow_probability(struct bf_codegen *program,
                                           const struct bf_matcher *matcher)
{
    float proba = *(float *)bf_matcher_payload(matcher);
    uint32_t threshold = (uint32_t)((double)UINT32_MAX * (proba / 100.0));
    int r;

    // Ensure L3 is IPv4 or IPv6, skip to next rule otherwise
    EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IP), 2));
    EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IPV6), 1));
    EMIT_FIXUP_JMP_NEXT_RULE(program, BPF_JMP_A(0));

    // Ensure L4 is TCP or UDP, skip to next rule otherwise
    EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_TCP, 2));
    EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_UDP, 1));
    EMIT_FIXUP_JMP_NEXT_RULE(program, BPF_JMP_A(0));

    r = bf_stub_load_header(program, BF_MATCHER_LAYER_4, BPF_REG_1);
    if (r)
        return r;

    /* Calculate flow hash using the bf_flow_hash elfstub.
     *
     * The elfstub computes a 32-bit hash from the packet's 5-tuple
     * (src ip, dst ip, src port, dst port, protocol) plus IPv6 flow label.
     * This ensures all packets in a flow get the same hash value, making
     * the probability decision consistent per-flow rather than per-packet.
     *
     * Arguments:
     * - r1: pointer to bf_runtime context
     * - r2: L3 protocol ID (from r7, set by prologue)
     * - r3: L4 protocol ID (from r8, set by prologue)
     *
     * Return: hash value in r0 */
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1,
                                -(int)sizeof(struct bf_runtime))); // r1 = ctx
    EMIT(program, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7)); // r2 = l3_proto
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_8)); // r3 = l4_proto

    // Call the elfstub - result in r0
    EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_FLOW_HASH);

    /* Compare the computed hash with the threshold based on probability.
     * The hash is uniformly distributed across 32 bits, so we compare against
     * UINT32_MAX * (proba / 100.0) to select the desired percentage of flows. */
    if (bf_matcher_get_negate(matcher)) {
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP32_IMM(BPF_JLE, BPF_REG_0, threshold, 0));
    } else {
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP32_IMM(BPF_JGT, BPF_REG_0, threshold, 0));
    }

    return 0;
}

/**
 * @brief Emit the instructions comparing one chunk of the sliced bytes.
 *
 * The chunk is loaded from the packet slice pointed by `R0` and compared
 * against the matcher's reference bytes. `R0` is left untouched, the other
 * registers are clobbered.
 *
 * @param program Program to emit into. Can't be NULL.
 * @param bytes Bytes matcher payload. Can't be NULL.
 * @param offset Offset of the chunk from the start of the slice.
 * @param chunk_size Size of the chunk to compare, in bytes: 1, 2, 4, or 8.
 * @param jmp_op Condition to jump on if the chunk doesn't match.
 * @param jmp On success, set to the comparison jump instruction. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_meta_bytes_gen_cmp(struct bf_codegen *program,
                                  const struct bf_matcher_bytes *bytes,
                                  uint16_t offset, uint8_t chunk_size,
                                  int jmp_op, struct bpf_insn *jmp)
{
    assert(program);
    assert(bytes);
    assert(jmp);

    switch (chunk_size) {
    case 8: {
        uint64_t chunk = 0;

        memcpy(&chunk, bytes->data + offset, sizeof(chunk));

        struct bpf_insn ld_imm64[2] = {BPF_LD_IMM64(BPF_REG_2, chunk)};

        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, offset));
        EMIT(program, ld_imm64[0]);
        EMIT(program, ld_imm64[1]);
        *jmp = BPF_JMP_REG(jmp_op, BPF_REG_1, BPF_REG_2, 0);
        break;
    }
    case 4: {
        uint32_t chunk = 0;

        memcpy(&chunk, bytes->data + offset, sizeof(chunk));
        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_0, offset));
        EMIT(program, BPF_MOV32_IMM(BPF_REG_2, chunk));
        *jmp = BPF_JMP_REG(jmp_op, BPF_REG_1, BPF_REG_2, 0);
        break;
    }
    case 2: {
        uint16_t chunk = 0;

        memcpy(&chunk, bytes->data + offset, sizeof(chunk));
        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_1, BPF_REG_0, offset));
        *jmp = BPF_JMP_IMM(jmp_op, BPF_REG_1, chunk, 0);
        break;
    }
    case 1: {
        uint8_t chunk = 0;

        memcpy(&chunk, bytes->data + offset, sizeof(chunk));
        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_0, offset));
        *jmp = BPF_JMP_IMM(jmp_op, BPF_REG_1, chunk, 0);
        break;
    }
    default:
        return bf_err_r(-EINVAL, "invalid bytes chunk size %u", chunk_size);
    }

    return 0;
}

static int _bf_matcher_generate_meta_bytes(struct bf_codegen *program,
                                           const struct bf_matcher *matcher)
{
    struct bf_jmpctx matched_jmps[_BF_META_BYTES_MAX_CHUNKS] = {};
    size_t n_matched_jmps = 0;
    struct bf_matcher_bytes bytes;
    const bool negate = bf_matcher_get_negate(matcher);
    int r = 0;

    assert(program);
    assert(matcher);

    if (bf_matcher_payload_len(matcher) != sizeof(bytes)) {
        return bf_err_r(-EINVAL, "invalid '%s' matcher payload size",
                        bf_matcher_type_to_str(BF_MATCHER_META_BYTES));
    }

    memcpy(&bytes, bf_matcher_payload(matcher), sizeof(bytes));

    if (bf_matcher_get_op(matcher) != BF_MATCHER_EQ || bytes.anchor < 0 ||
        bytes.anchor >= _BF_MATCHER_BYTES_ANCHOR_MAX || bytes.len == 0 ||
        bytes.len > BF_MATCHER_META_BYTES_MAX_LEN) {
        return bf_err_r(-EINVAL, "invalid '%s' matcher payload",
                        bf_matcher_type_to_str(BF_MATCHER_META_BYTES));
    }

    switch (bytes.anchor) {
    case BF_MATCHER_BYTES_ANCHOR_L3: {
        _clean_bf_jmpctx_ struct bf_jmpctx no_ip = bf_jmpctx_default();

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_offset)));
        if (bytes.offset)
            EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, bytes.offset));

        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_hdr)));

        /* Non-IP L3 protocols (e.g. ARP) have no L3 header slice, hence no
         * known end of payload: skip the bounds check, bpf_dynptr_slice()
         * below would return NULL on an out-of-bounds read anyway. */
        no_ip = bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 0));

        EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_2));
        EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, bytes.len));
        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10,
                                  BF_PROG_CTX_OFF(ip_payload_end)));
        EMIT_FIXUP_JMP_NEXT_RULE(program,
                                 BPF_JMP_REG(BPF_JGT, BPF_REG_3, BPF_REG_4, 0));
        break;
    }
    case BF_MATCHER_BYTES_ANCHOR_L4:
        /* L4 bytes can only be matched on an unfragmented or first-fragment
         * IPv4/IPv6 packet which does have a next header. If any of these
         * conditions is false, the matcher can't be applied: the rule is
         * skipped, even when the matcher is negated. */
        EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_hdr)));
        EMIT_FIXUP_JMP_NEXT_RULE(program,
                                 BPF_JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 0));

        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_1, BPF_REG_10,
                                  BF_PROG_CTX_OFF(frag_offset)));
        EMIT_FIXUP_JMP_NEXT_RULE(program,
                                 BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, 0));

        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_NONE, 0));

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l4_offset)));
        if (bytes.offset)
            EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, bytes.offset));

        EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_2));
        EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, bytes.len));
        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10,
                                  BF_PROG_CTX_OFF(ip_payload_end)));
        EMIT_FIXUP_JMP_NEXT_RULE(program,
                                 BPF_JMP_REG(BPF_JGT, BPF_REG_3, BPF_REG_4, 0));
        break;
    default:
        return bf_err_r(-EINVAL, "invalid '%s' matcher anchor %d",
                        bf_matcher_type_to_str(BF_MATCHER_META_BYTES),
                        bytes.anchor);
    }

    /* Copy the bytes into the scratch area: bpf_dynptr_slice() copies the data
     * there if it is not contiguous in the packet. */
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(scratch)));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_4, bytes.len));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");
    EMIT_FIXUP_JMP_NEXT_RULE(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));

    for (uint16_t offset = 0; offset < bytes.len;) {
        bool last;
        int jmp_op;
        struct bpf_insn jmp;
        uint8_t chunk_size;

        if (bytes.len - offset >= 8)
            chunk_size = 8;
        else if (bytes.len - offset >= 4)
            chunk_size = 4;
        else if (bytes.len - offset >= 2)
            chunk_size = 2;
        else
            chunk_size = 1;

        last = offset + chunk_size == bytes.len;

        /* Without negation, any mismatch skips the rule. With negation, a
         * mismatch means the matcher is satisfied: jump past the remaining
         * comparisons. If every chunk matches, the negated matcher fails. */
        jmp_op = (negate && last) ? BPF_JEQ : BPF_JNE;

        r = _bf_meta_bytes_gen_cmp(program, &bytes, offset, chunk_size, jmp_op,
                                   &jmp);
        if (r)
            goto cleanup;

        if (negate && !last) {
            if (n_matched_jmps == _BF_META_BYTES_MAX_CHUNKS) {
                r = bf_err_r(-E2BIG, "too many chunks for '%s' matcher",
                             bf_matcher_type_to_str(BF_MATCHER_META_BYTES));
                goto cleanup;
            }

            matched_jmps[n_matched_jmps++] = bf_jmpctx_get(program, jmp);
        } else {
            r = bf_codegen_emit_fixup(program, BF_FIXUP_TYPE_JMP_NEXT_RULE, jmp,
                                      NULL);
            if (r)
                goto cleanup;
        }

        offset += chunk_size;
    }

cleanup:
    while (n_matched_jmps)
        bf_jmpctx_cleanup(&matched_jmps[--n_matched_jmps]);

    return r;
}

int bf_matcher_generate_meta(struct bf_codegen *program,
                             const struct bf_matcher *matcher)
{
    switch (bf_matcher_get_type(matcher)) {
    case BF_MATCHER_META_IFACE:
        return _bf_matcher_generate_meta_iface(program, matcher);
    case BF_MATCHER_META_L3_PROTO: {
        uint16_t be_val = htobe16(*(uint16_t *)bf_matcher_payload(matcher));
        return bf_cmp_value(program, matcher, &be_val, 2, BPF_REG_7);
    }
    case BF_MATCHER_META_L4_PROTO:
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, BF_L4_PROTO_UNKNOWN, 0));
        return bf_cmp_value(program, matcher, bf_matcher_payload(matcher), 1,
                            BPF_REG_8);
    case BF_MATCHER_META_PROBABILITY:
        return _bf_matcher_generate_meta_probability(program, matcher);
    case BF_MATCHER_META_FLOW_PROBABILITY:
        return _bf_matcher_generate_meta_flow_probability(program, matcher);
    case BF_MATCHER_META_BYTES:
        return _bf_matcher_generate_meta_bytes(program, matcher);
    case BF_MATCHER_META_PID:
    case BF_MATCHER_META_SPORT:
    case BF_MATCHER_META_DPORT:
    case BF_MATCHER_META_MARK:
    case BF_MATCHER_META_FLOW_HASH:
        return bf_err_r(-ENOTSUP,
                        "matcher '%s' requires flavor-specific dispatch",
                        bf_matcher_type_to_str(bf_matcher_get_type(matcher)));
    default:
        return bf_err_r(-EINVAL, "unknown matcher type %d",
                        bf_matcher_get_type(matcher));
    }
}
