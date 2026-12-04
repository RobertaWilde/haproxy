/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Trusted forwarders ("trusted" section): configuration storage and
 * right-to-left trusted-hop parsing engine for forwarding headers such as
 * X-Forwarded-For.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/tools.h>
#include <haproxy/trusted.h>

struct trusted_net *trusted_networks = NULL;

/* Skip OWS (optional whitespace, RFC 7230) starting at <p>, bounded by <end>. */
static inline const char *skip_ows(const char *p, const char *end)
{
	while (p < end && (*p == ' ' || *p == '\t'))
		p++;
	return p;
}

int trusted_addr_match(const struct sockaddr_storage *addr)
{
	const struct trusted_net *tn;

	if (!addr || addr->ss_family == AF_UNSPEC)
		return 0;

	for (tn = trusted_networks; tn; tn = tn->next) {
		if (!ipcmp2net(addr, &tn->net))
			return 1;
	}
	return 0;
}

/* Parse one chain entry covering [<start>, <end>) (OWS already trimmed) into
 * <sa>. A bare IP (v4 or v6, with or without brackets) is accepted; anything
 * carrying a port, an obfuscated identifier or an unknown syntax is rejected
 * so that it can be reported as invalid instead of being silently trusted.
 * Returns 1 on success, 0 otherwise.
 */
static int parse_entry(const char *start, int len, struct sockaddr_storage *sa)
{
	char tmp[INET6_ADDRSTRLEN + 1];
	const char *p = start;
	int n = len;

	if (n <= 0 || n > (int)sizeof(tmp) - 1)
		return 0;

	/* Strip surrounding brackets used around IPv6 literals. */
	if (n >= 2 && p[0] == '[' && p[n - 1] == ']') {
		p++;
		n -= 2;
		if (n <= 0)
			return 0;
	}

	/* No explicit port or obfuscated identifier: str2ip2() only accepts a
	 * bare IPv4 or IPv6 literal, so a token carrying a port fails here.
	 */
	memcpy(tmp, p, n);
	tmp[n] = 0;

	if (!str2ip2(tmp, sa, 0))
		return 0;

	return sa->ss_family == AF_INET || sa->ss_family == AF_INET6;
}

void trusted_parse_chain(const char *str, size_t len,
                         const struct sockaddr_storage *peer,
                         struct trusted_result *res)
{
	/* Offsets and addresses of at most TRUSTED_CHAIN_MAX_HOPS entries,
	 * indexed from the right (index 0 = closest hop).
	 */
	struct {
		int off;
		int len;
		struct sockaddr_storage addr;
		unsigned char valid;
	} hops[TRUSTED_CHAIN_MAX_HOPS];

	const char *end = str + len;
	const char *scan = end;
	int nhops = 0;
	int total_nonempty = 0;
	int i;

	memset(res, 0, sizeof(*res));
	res->client.ss_family = AF_UNSPEC;

	/* Tokenize from the right: split on commas, trim OWS, keep the last
	 * TRUSTED_CHAIN_MAX_HOPS entries. The walk is a single reverse scan; the
	 * total number of entries is always counted, even when the cap truncates
	 * the (leftmost, irrelevant) part of an oversized chain.
	 */
	while (scan > str) {
		const char *tok_end = scan;
		const char *comma;
		const char *tok_start;

		/* Trim trailing OWS by walking back from the right boundary. */
		while (tok_end > str &&
		       (tok_end[-1] == ' ' || tok_end[-1] == '\t'))
			tok_end--;

		if (tok_end <= str)
			break;

		/* Search for the last comma strictly before this token. The
		 * size-based form keeps all pointer arithmetic within the
		 * object and avoids going below <str>, which would be UB.
		 */
		comma = memrchr(str, ',', tok_end - str);
		tok_start = comma ? comma + 1 : str;
		tok_start = skip_ows(tok_start, tok_end);

		if (tok_start < tok_end) {
			total_nonempty++;
			if (nhops < TRUSTED_CHAIN_MAX_HOPS) {
				memset(&hops[nhops].addr, 0, sizeof(hops[nhops].addr));
				hops[nhops].off = (int)(tok_start - str);
				hops[nhops].len = (int)(tok_end - tok_start);
				hops[nhops].valid = parse_entry(tok_start, hops[nhops].len,
				                                &hops[nhops].addr);
				nhops++;
			}
		}

		if (!comma)
			break;
		scan = comma;
	}

	/* Report the real chain size, including any truncated leftmost entries.
	 * Entries beyond the cap are on the far left of the chain, hence on the
	 * untrusted side: account for them as potential spoofed entries.
	 */
	res->hops = total_nonempty;
	res->spoofed_hops = total_nonempty - nhops;

	/* The immediate sender (the TCP peer) is the root of the trust chain.
	 * If it is not a trusted proxy, every header entry is attacker data:
	 * nothing can be stripped or trusted.
	 */
	if (!trusted_addr_match(peer))
		return;
	res->peer_trusted = 1;

	for (i = 0; i < nhops; i++) {
		if (!hops[i].valid || !trusted_addr_match(&hops[i].addr)) {
			/* First non-trusted entry from the right: this is the
			 * real client. Everything further left is spoofed.
			 */
			if (hops[i].valid) {
				res->client = hops[i].addr;
				res->client_off = hops[i].off;
				res->client_len = hops[i].len;
			}
			else {
				res->invalid_hops++;
			}

			/* Entries further left cannot be trusted either, count
			 * them as spoofed (valid) or invalid separately.
			 */
			for (int j = i + 1; j < nhops; j++) {
				if (hops[j].valid)
					res->spoofed_hops++;
				else
					res->invalid_hops++;
			}
			res->trusted_hops = i;
			return;
		}

		res->trusted_hops++;
	}

	/* All present entries are trusted proxies (or the chain was empty): the
	 * only defensible source is the connection peer itself.
	 */
	if (nhops > 0) {
		res->client = *peer;
	}
}

int trusted_add_network(const char *spec)
{
	struct trusted_net *tn;
	struct in_addr v4, v4mask;
	struct in6_addr v6;
	unsigned char v6mask;

	tn = calloc(1, sizeof(*tn));
	if (!tn)
		return 0;

	if (str2net(spec, 0, &v4, &v4mask)) {
		tn->net.family = AF_INET;
		tn->net.addr.v4.ip = v4;
		tn->net.addr.v4.mask = v4mask;
	}
	else if (str62net(spec, &v6, &v6mask)) {
		tn->net.family = AF_INET6;
		tn->net.addr.v6.ip = v6;
		len2mask6(v6mask, &tn->net.addr.v6.mask);
		tn->net.addr.v6.ip = v6;
		for (int b = 0; b < 16; b++)
			tn->net.addr.v6.ip.s6_addr[b] &= tn->net.addr.v6.mask.s6_addr[b];
	}
	else {
		free(tn);
		return 0;
	}

	tn->next = trusted_networks;
	trusted_networks = tn;
	return 1;
}

void trusted_deinit(void)
{
	struct trusted_net *tn = trusted_networks;

	trusted_networks = NULL;
	while (tn) {
		struct trusted_net *next = tn->next;

		free(tn);
		tn = next;
	}
}

int trusted_result_explain(const struct trusted_result *res, char **out)
{
	const char *state;
	char client[INET6_ADDRSTRLEN] = "-";

	if (res->client.ss_family == AF_INET) {
		inet_ntop(AF_INET,
		          &((const struct sockaddr_in *)&res->client)->sin_addr,
		          client, sizeof(client));
	}
	else if (res->client.ss_family == AF_INET6) {
		inet_ntop(AF_INET6,
		          &((const struct sockaddr_in6 *)&res->client)->sin6_addr,
		          client, sizeof(client));
	}

	if (res->hops == 0)
		state = "chain-empty";
	else if (!res->peer_trusted)
		state = "peer-untrusted";
	else if (res->invalid_hops)
		state = "invalid-entry";
	else if (res->trusted_hops == res->hops && res->invalid_hops == 0)
		state = "all-trusted";
	else if (res->spoofed_hops)
		state = "spoofed-entries-dropped";
	else
		state = "single-client";

	return memprintf(out,
	                 "state=%s hops=%d trusted_hops=%d spoofed_hops=%d invalid_hops=%d peer_trusted=%d client=%s",
	                 state, res->hops, res->trusted_hops,
	                 res->spoofed_hops, res->invalid_hops,
	                 res->peer_trusted, client) != NULL;
}

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
