/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <stddef.h>

#include "cgen/runtime.h"

#define EH_COMMON_OFFSET 1
#define EH_COMMON_SHIFT 3
#define EH_AH_OFFSET 2
#define EH_AH_SHIFT 2
#define BF_IPV6_FRAG_OFFSET_MASK_BE bpf_htons(0xfff8U)

int bf_parse_ipv6(struct bf_runtime *ctx)
{
    struct ipv6hdr *ip6hdr = ctx->l3_hdr;
    __u8 next_hdr_type = ip6hdr->nexthdr;
    __be16 frag_offset = 0;

    ctx->l4_offset = ctx->l3_offset + sizeof(struct ipv6hdr);

    for (int i = 0; i <= BF_IPV6_EXT_MAX_CHAIN; ++i) {
        struct
        {
            __u8 nexthdr;
            __u8 hdrlen;
            union
            {
                struct
                {
                    __be16 offset;
                    __be32 id;
                } __attribute__((packed, aligned(2))) fragment;
            };
        } _ext, *ext;
        __u8 hdrlen;
        __u8 offset;
        __u8 shift;

        static_assert(sizeof(_ext) == 8, "IPv6 extension slice size");

        switch (next_hdr_type) {
        case IPPROTO_HOPOPTS:
        case IPPROTO_ROUTING:
        case IPPROTO_DSTOPTS:
        case IPPROTO_FRAGMENT:
        case IPPROTO_AH:
        case IPPROTO_MH:
            break;
        default:
            return next_hdr_type;
        }

        // A later fragment can announce an extension it does not carry.
        if (frag_offset)
            return BF_L4_PROTO_UNKNOWN;

        if (i == BF_IPV6_EXT_MAX_CHAIN)
            return -1;

        // All supported extensions have at least eight bytes.
        ext =
            bpf_dynptr_slice(&ctx->dynptr, ctx->l4_offset, &_ext, sizeof(_ext));
        if (!ext)
            return -1;

        // Only the IPv6 header can announce Hop-by-Hop Options.
        if (ext->nexthdr == IPPROTO_HOPOPTS)
            return -1;

        // RFC 6275 section 9.2 requires Payload Proto to be IPPROTO_NONE.
        if (next_hdr_type == IPPROTO_MH) {
            if (ext->nexthdr != IPPROTO_NONE)
                return -1;

            return IPPROTO_NONE;
        }

        hdrlen = ext->hdrlen;

        if (next_hdr_type == IPPROTO_AH) {
            offset = EH_AH_OFFSET;
            shift = EH_AH_SHIFT;
        } else if (next_hdr_type == IPPROTO_FRAGMENT) {
            frag_offset = ext->fragment.offset & BF_IPV6_FRAG_OFFSET_MASK_BE;

            if (frag_offset) {
                ctx->frag_offset = frag_offset;
                next_hdr_type = ext->nexthdr;
                continue;
            }

            // The Fragment header has a fixed size and uses a reserved byte.
            hdrlen = 0;
            offset = sizeof(_ext);
            shift = 0;
        } else {
            offset = EH_COMMON_OFFSET;
            shift = EH_COMMON_SHIFT;
        }

        ctx->l4_offset += (hdrlen + offset) << shift;
        next_hdr_type = ext->nexthdr;
    }

    return -1;
}
