/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ipv6.h>

#include <bpf/bpf_helpers.h>
#include <stddef.h>

#include "cgen/runtime.h"

#define EH_COMMON_OFFSET 1
#define EH_COMMON_SHIFT 3
#define EH_AH_OFFSET 2
#define EH_AH_SHIFT 2
#define EH_FRAG_OFFSET 8
#define EH_FRAG_SHIFT 0

/* Keep these bits in sync with cgen/packet.c. */
#define BF_IPV6_EH_HOPOPTS (1U << 0U)
#define BF_IPV6_EH_ROUTING (1U << 1U)
#define BF_IPV6_EH_FRAGMENT (1U << 2U)
#define BF_IPV6_EH_AH (1U << 3U)
#define BF_IPV6_EH_DSTOPTS (1U << 4U)
#define BF_IPV6_EH_MH (1U << 5U)

int bf_parse_ipv6(struct bf_runtime *ctx)
{
    struct ipv6hdr *ip6hdr = ctx->l3_hdr;
    __u8 next_hdr_type = ip6hdr->nexthdr;
    __u8 ipv6_eh = 0;
    int ret = -1;

    ctx->l4_offset = ctx->l3_offset + sizeof(struct ipv6hdr);

    for (int i = 0; i <= BF_IPV6_EXT_MAX_CHAIN; ++i) {
        struct ipv6_opt_hdr _ext;
        struct ipv6_opt_hdr *ext;
        __u8 hdrlen;
        __u8 offset;
        __u8 shift;

        switch (next_hdr_type) {
        case IPPROTO_HOPOPTS:
            ipv6_eh |= BF_IPV6_EH_HOPOPTS;
            break;
        case IPPROTO_ROUTING:
            ipv6_eh |= BF_IPV6_EH_ROUTING;
            break;
        case IPPROTO_DSTOPTS:
            ipv6_eh |= BF_IPV6_EH_DSTOPTS;
            break;
        case IPPROTO_FRAGMENT:
            ipv6_eh |= BF_IPV6_EH_FRAGMENT;
            break;
        case IPPROTO_AH:
            ipv6_eh |= BF_IPV6_EH_AH;
            break;
        case IPPROTO_MH:
            ipv6_eh |= BF_IPV6_EH_MH;
            break;
        default:
            ret = next_hdr_type;
            goto out;
        }

        if (i == BF_IPV6_EXT_MAX_CHAIN)
            return -1;

        ext =
            bpf_dynptr_slice(&ctx->dynptr, ctx->l4_offset, &_ext, sizeof(_ext));
        if (!ext)
            return -1;

        hdrlen = ext->hdrlen;

        if (next_hdr_type == IPPROTO_AH) {
            offset = EH_AH_OFFSET;
            shift = EH_AH_SHIFT;
        } else if (next_hdr_type == IPPROTO_FRAGMENT) {
            // Fixed size: the second byte is reserved, not a length
            hdrlen = 0;
            offset = EH_FRAG_OFFSET;
            shift = EH_FRAG_SHIFT;
        } else {
            offset = EH_COMMON_OFFSET;
            shift = EH_COMMON_SHIFT;
        }

        ctx->l4_offset += (hdrlen + offset) << shift;
        next_hdr_type = ext->nexthdr;
    }

out:
    ctx->ipv6_eh = ipv6_eh;
    return ret;
}
