/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <stddef.h>

#include "cgen/runtime.h"

#define BF_IPV6_FRAG_OFFSET_MASK_BE bpf_htons(0xfff8U)
#define BF_HIP_MIN_LEN 40U
#define BF_SHIM6_PAYLOAD_FLAG 0x80U

extern int bpf_iter_num_new(struct bpf_iter_num *iter, int start, int end);
extern int *bpf_iter_num_next(struct bpf_iter_num *iter);
extern void bpf_iter_num_destroy(struct bpf_iter_num *iter);

static __always_inline int _bf_ipv6_parse_hopopts(struct bf_runtime *ctx,
                                                  __u32 start, __u32 end)
{
    __u32 available = ctx->ip_payload_end - start;
    __u32 offset = start + sizeof(struct ipv6_opt_hdr);
    struct bpf_iter_num iter;
    __u32 jumbo_length = 0;
    int ret = -1;

    if (available <= 65535U)
        return -1;

    // Pad1 is the smallest option, so each byte needs at most one iteration.
    bpf_iter_num_new(&iter, 0, end - offset);
    while (bpf_iter_num_next(&iter)) {
        __u8 field_buf;
        const __u8 *field;
        __u8 type, data_len;
        __u32 option_len;

        if (offset >= end)
            break;

        field = bpf_dynptr_slice(&ctx->dynptr, offset, &field_buf, 1);
        if (!field)
            goto out;
        type = *field;
        if (type == IPV6_TLV_PAD1) {
            ++offset;
            continue;
        }

        if (end - offset < 2)
            goto out;
        field = bpf_dynptr_slice(&ctx->dynptr, offset + 1, &field_buf, 1);
        if (!field)
            goto out;

        data_len = *field;
        option_len = 2U + data_len;
        if (option_len > end - offset)
            goto out;

        if (type == IPV6_TLV_JUMBO) {
            __u8 length_bytes[sizeof(__be32)];
            const __u8 *payload_length;
            __be32 length_be;

            // RFC 2675 requires 4n+2 alignment.
            if (jumbo_length || data_len != sizeof(length_be) ||
                ((offset - start) & 3) != 2)
                goto out;

            payload_length = bpf_dynptr_slice(
                &ctx->dynptr, offset + 2, length_bytes, sizeof(length_bytes));
            if (!payload_length)
                goto out;
            __builtin_memcpy(&length_be, payload_length, sizeof(length_be));
            jumbo_length = bpf_ntohl(length_be);
            if (jumbo_length <= 65535U || jumbo_length > available)
                goto out;
        }

        offset += option_len;
    }

    if (offset != end || !jumbo_length)
        goto out;
    ctx->ip_payload_end = start + jumbo_length;
    ret = 0;

out:
    bpf_iter_num_destroy(&iter);
    return ret;
}

int bf_parse_ipv6(struct bf_runtime *ctx)
{
    struct ipv6hdr *ip6hdr = ctx->l3_hdr;
    __u8 next_hdr_type = ip6hdr->nexthdr;
    __u32 offset = ctx->l4_offset;
    __u32 payload_end = ctx->ip_payload_end;
    __be16 frag_offset = 0;
    __u8 ipv6_eh = 0;
    int headers = 0;
    int ret = -1;

    // Find the Jumbo Payload option before the extension loop so the
    // verifier does not explore nested loops.
    if (next_hdr_type == IPPROTO_HOPOPTS) {
        struct ipv6_opt_hdr buf;
        const struct ipv6_opt_hdr *hop;
        __u32 end;
        __u8 last_byte;

        if (offset + sizeof(buf) > payload_end)
            return -1;
        hop = bpf_dynptr_slice(&ctx->dynptr, offset, &buf, sizeof(buf));
        if (!hop)
            return -1;
        next_hdr_type = hop->nexthdr;
        if (next_hdr_type == IPPROTO_HOPOPTS)
            return -1;

        end = offset + (hop->hdrlen + 1U) * 8;
        if (end > payload_end ||
            !bpf_dynptr_slice(&ctx->dynptr, end - 1, &last_byte,
                              sizeof(last_byte)))
            return -1;
        if (!ip6hdr->payload_len && _bf_ipv6_parse_hopopts(ctx, offset, end))
            return -1;

        offset = end;
        payload_end = ctx->ip_payload_end;
        ipv6_eh |= 1U << BF_IPV6_EXTHDR_HOP;
        ++headers;
    }

    for (; headers <= BF_IPV6_EXT_MAX_CHAIN; ++headers) {
        struct
        {
            __u8 nexthdr;
            __u8 hdrlen;
            union
            {
                __u8 shim6_flags;
                struct
                {
                    __be16 offset;
                    __be32 id;
                } __attribute__((packed, aligned(2))) fragment;
            };
        } _ext, *ext;
        __u32 len;
        __u32 end;
        __u8 last_byte;
        __u8 exthdr;

        static_assert(sizeof(_ext) == 8, "IPv6 extension slice size");

        switch (next_hdr_type) {
        case IPPROTO_ROUTING:
            exthdr = BF_IPV6_EXTHDR_ROUTING;
            break;
        case IPPROTO_DSTOPTS:
            exthdr = BF_IPV6_EXTHDR_DST;
            break;
        case IPPROTO_FRAGMENT:
            exthdr = BF_IPV6_EXTHDR_FRAG;
            break;
        case IPPROTO_AH:
            exthdr = BF_IPV6_EXTHDR_AH;
            break;
        case IPPROTO_MH:
            exthdr = BF_IPV6_EXTHDR_MH;
            break;
        case BF_IPPROTO_HIP:
            exthdr = BF_IPV6_EXTHDR_HIP;
            break;
        case BF_IPPROTO_SHIM6:
            exthdr = BF_IPV6_EXTHDR_SHIM6;
            break;
        default:
            ret = next_hdr_type;
            goto out;
        }

        // A later fragment can announce an extension it does not carry.
        if (frag_offset) {
            ret = BF_L4_PROTO_UNKNOWN;
            goto out;
        }

        if (headers == BF_IPV6_EXT_MAX_CHAIN ||
            offset + sizeof(_ext) > payload_end)
            return -1;

        // All supported extensions have at least eight bytes.
        ext = bpf_dynptr_slice(&ctx->dynptr, offset, &_ext, sizeof(_ext));
        if (!ext)
            return -1;

        len = (ext->hdrlen + 1U) * 8;
        if (next_hdr_type == IPPROTO_AH)
            len = (ext->hdrlen + 2U) * 4;
        else if (next_hdr_type == IPPROTO_FRAGMENT)
            len = sizeof(_ext);
        else if (next_hdr_type == BF_IPPROTO_HIP && len < BF_HIP_MIN_LEN)
            return -1;

        // The entire header must fit, including a terminal extension.
        end = offset + len;
        if (end > payload_end ||
            (len > sizeof(_ext) &&
             !bpf_dynptr_slice(&ctx->dynptr, end - 1, &last_byte,
                               sizeof(last_byte))))
            return -1;

        // Only record the headers the packet carries in full.
        ipv6_eh |= 1U << exthdr;

        // RFC 5533 section 5.2 fixes the Shim6 payload header at eight bytes.
        if (next_hdr_type == BF_IPPROTO_SHIM6 &&
            (ext->shim6_flags & BF_SHIM6_PAYLOAD_FLAG)) {
            if (ext->hdrlen)
                return -1;
        } else if (next_hdr_type == IPPROTO_MH) {
            if (ext->nexthdr != IPPROTO_NONE)
                return -1;

            ret = IPPROTO_NONE;
            goto out;
        } else if (next_hdr_type == BF_IPPROTO_HIP ||
                   next_hdr_type == BF_IPPROTO_SHIM6) {
            // Treat HIP and Shim6 control as terminal, regardless of trailing data.
            ret = next_hdr_type;
            goto out;
        }

        // Only the IPv6 header can announce Hop-by-Hop Options.
        if (ext->nexthdr == IPPROTO_HOPOPTS)
            return -1;

        if (next_hdr_type == IPPROTO_FRAGMENT) {
            frag_offset = ext->fragment.offset & BF_IPV6_FRAG_OFFSET_MASK_BE;

            // Jumbograms cannot contain a Fragment header.
            if (!ip6hdr->payload_len)
                return -1;

            if (frag_offset) {
                ctx->frag_offset = frag_offset;
                next_hdr_type = ext->nexthdr;
                continue;
            }
        }

        offset = end;
        next_hdr_type = ext->nexthdr;
    }

out:
    ctx->l4_offset = offset;
    ctx->ipv6_eh = ipv6_eh;
    return ret;
}
