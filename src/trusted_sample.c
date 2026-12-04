/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Sample fetches and converters backed by the trusted-hop parsing engine.
 *
 * Keywords exposed:
 *   trusted_addr          (fetch, addr)  real client address after stripping
 *   trusted_hops          (fetch, sint)  total entries in the forwarding chain
 *   trusted_hops_stripped (fetch, sint)  trailing trusted entries removed
 *   trusted_hops_spoofed  (fetch, sint)  untrusted entries left of the client
 *   trusted_hops_invalid  (fetch, sint)  entries that are not valid addresses
 *   trusted_explain       (fetch, str)   human readable parsing explanation
 *   trusted_chain          (fetch, str)   sanitized chain keeping only the client
 *
 *   <str>.trusted         (converter, str -> addr) parse a forwarding header
 *
 * The fetches operate on the X-Forwarded-For request header and the actual
 * connection source. The converter performs the same parsing on an arbitrary
 * string so other forwarding headers (e.g. Forwarded) can be supported.
 */

#define _GNU_SOURCE

#include <haproxy/api.h>
#include <haproxy/chunk.h>
#include <haproxy/fd.h>
#include <haproxy/http.h>
#include <haproxy/http_htx.h>
#include <haproxy/http_fetch.h>
#include <haproxy/sample.h>
#include <haproxy/sc_strm.h>
#include <haproxy/session.h>
#include <haproxy/stream.h>
#include <haproxy/thread.h>
#include <haproxy/tools.h>
#include <haproxy/trusted.h>

#define TRUSTED_XFF_HDR "x-forwarded-for"
#define SMP_REQ_CHN(smp) ((smp)->strm ? &(smp)->strm->req : NULL)

/* Resolve the actual connection source for the current sample. */
static const struct sockaddr_storage *trusted_sample_peer(const struct sample *smp)
{
	if (smp->strm)
		return sc_src(smp->strm->scf);
	if (smp->sess)
		return sess_src(smp->sess);
	return NULL;
}

/* Run the engine against the X-Forwarded-For request header. Returns the
 * number of bytes of the header value (0 when absent) and fills <res>.
 */
static size_t trusted_fetch_chain(const struct sample *smp, struct trusted_result *res)
{
	struct sample *mut = (struct sample *)smp;
	struct channel *chn = SMP_REQ_CHN(mut);
	struct htx *htx = smp_prefetch_htx(mut, chn, NULL, 1);
	struct http_hdr_ctx ctx;
	const struct sockaddr_storage *peer = trusted_sample_peer(smp);
	struct ist value;

	memset(&ctx, 0, sizeof(ctx));
	memset(res, 0, sizeof(*res));
	res->client.ss_family = AF_UNSPEC;

	if (!htx || !http_find_header(htx, ist(TRUSTED_XFF_HDR), &ctx, 1))
		return 0;

	value = htx_get_blk_value(htx, ctx.blk);
	trusted_parse_chain(istptr(value), istlen(value), peer, res);
	return istlen(value);
}

static void smp_set_addr_result(struct sample *smp, const struct trusted_result *res)
{
	if (res->client.ss_family == AF_INET) {
		smp->data.u.ipv4 = ((const struct sockaddr_in *)&res->client)->sin_addr;
		smp->data.type = SMP_T_IPV4;
	}
	else if (res->client.ss_family == AF_INET6) {
		smp->data.u.ipv6 = ((const struct sockaddr_in6 *)&res->client)->sin6_addr;
		smp->data.type = SMP_T_IPV6;
	}
	else {
		smp->data.type = SMP_T_ADDR;
	}
	smp->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
}

static int smp_fetch_trusted_addr(const struct arg *args, struct sample *smp,
                                  const char *kw, void *private)
{
	struct trusted_result res;

	if (!trusted_fetch_chain(smp, &res))
		return 0;
	if (res.client.ss_family == AF_UNSPEC)
		return 0;

	smp_set_addr_result(smp, &res);
	return 1;
}

static int smp_fetch_trusted_count(const struct arg *args, struct sample *smp,
                                   const char *kw, void *private)
{
	struct trusted_result res;

	trusted_fetch_chain(smp, &res);

	if (strcmp(kw, "trusted_hops") == 0)
		smp->data.u.sint = res.hops;
	else if (strcmp(kw, "trusted_hops_stripped") == 0)
		smp->data.u.sint = res.trusted_hops;
	else if (strcmp(kw, "trusted_hops_spoofed") == 0)
		smp->data.u.sint = res.spoofed_hops;
	else /* trusted_hops_invalid */
		smp->data.u.sint = res.invalid_hops;

	smp->data.type = SMP_T_SINT;
	smp->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
	return 1;
}

static int smp_fetch_trusted_explain(const struct arg *args, struct sample *smp,
                                     const char *kw, void *private)
{
	struct trusted_result res;
	struct buffer *temp;
	char *explain = NULL;

	trusted_fetch_chain(smp, &res);

	temp = get_trash_chunk();
	if (!temp)
		return 0;

	if (!trusted_result_explain(&res, &explain))
		return 0;

	chunk_reset(temp);
	if (!chunk_strcat(temp, explain)) {
		free(explain);
		return 0;
	}
	free(explain);

	smp->data.type = SMP_T_STR;
	smp->data.u.str = *temp;
	smp->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
	return 1;
}

/* Emit the sanitized forwarding chain: only the real client entry is kept,
 * the trusted suffix and every spoofed/invalid entry on its left are removed.
 * Used to rewrite X-Forwarded-For so the backend never receives attacker data.
 */
static int smp_fetch_trusted_chain(const struct arg *args, struct sample *smp,
                                   const char *kw, void *private)
{
	struct trusted_result res;
	struct channel *chn = SMP_REQ_CHN(smp);
	struct htx *htx = smp_prefetch_htx(smp, chn, NULL, 1);
	struct http_hdr_ctx ctx;
	struct ist value;
	struct buffer *temp;

	memset(&ctx, 0, sizeof(ctx));
	if (!htx || !http_find_header(htx, ist(TRUSTED_XFF_HDR), &ctx, 1))
		return 0;

	value = htx_get_blk_value(htx, ctx.blk);
	trusted_parse_chain(istptr(value), istlen(value), trusted_sample_peer(smp), &res);

	if (res.client.ss_family == AF_UNSPEC || res.client_len == 0)
		return 0;

	temp = get_trash_chunk();
	if (!temp)
		return 0;
	chunk_reset(temp);
	if (!chunk_memcat(temp, istptr(value) + res.client_off, res.client_len))
		return 0;

	smp->data.type = SMP_T_STR;
	smp->data.u.str = *temp;
	smp->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
	return 1;
}

/* Converter: parse the input string as a forwarding chain and emit the real
 * client address. Fails (returns 0) when no defensible client can be derived,
 * which leaves the expression unmodified instead of emitting a wrong address.
 */
static int sample_conv_trusted(const struct arg *args, struct sample *smp, void *private)
{
	const struct sockaddr_storage *peer;
	struct trusted_result res;

	if (smp->data.type != SMP_T_STR)
		return 0;

	peer = trusted_sample_peer(smp);
	trusted_parse_chain(smp->data.u.str.area, smp->data.u.str.data, peer, &res);

	if (res.client.ss_family == AF_UNSPEC)
		return 0;

	smp_set_addr_result(smp, &res);
	return 1;
}

/* Note: must not be declared <const> as its list will be overwritten. */
static struct sample_fetch_kw_list sample_fetch_keywords = {ILH, {
	{ "trusted_addr",          smp_fetch_trusted_addr,    0, NULL, SMP_T_ADDR, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_hops",          smp_fetch_trusted_count,   0, NULL, SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_hops_stripped", smp_fetch_trusted_count,   0, NULL, SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_hops_spoofed",  smp_fetch_trusted_count,   0, NULL, SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_hops_invalid",  smp_fetch_trusted_count,   0, NULL, SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_explain",       smp_fetch_trusted_explain, 0, NULL, SMP_T_STR,  SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "trusted_chain",         smp_fetch_trusted_chain,   0, NULL, SMP_T_STR,  SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ /* END */ },
}};

INITCALL1(STG_REGISTER, sample_register_fetches, &sample_fetch_keywords);

static struct sample_conv_kw_list sample_conv_kws = {ILH, {
	{ "trusted", sample_conv_trusted, 0, NULL, SMP_T_STR, SMP_T_ADDR },
	{ NULL, NULL, 0, 0, 0 },
}};

INITCALL1(STG_REGISTER, sample_register_convs, &sample_conv_kws);

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
