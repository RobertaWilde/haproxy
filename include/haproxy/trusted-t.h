/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Trusted forwarders ("trusted" section) and trusted-hop parsing types.
 *
 * A "trusted" section lists the addresses/CIDR of the proxies that are
 * allowed to append entries to a forwarding header such as
 * X-Forwarded-For. The parsing engine walks the received header from right
 * to left (i.e. from the closest hop to the furthest one) and strips every
 * entry that was appended by a trusted proxy. The first entry that does not
 * match a trusted network is the real client address; everything to its
 * left is either spoofed or untrusted and must not be relied upon.
 */
#ifndef _HAPROXY_TRUSTED_T_H
#define _HAPROXY_TRUSTED_T_H

#include <sys/socket.h>

#include <haproxy/tools-t.h>

/* Maximum number of entries kept while parsing a forwarding chain. Chains
 * longer than this are truncated at the left side, which is exactly the
 * part that would be discarded anyway by the right-to-left walk.
 */
#define TRUSTED_CHAIN_MAX_HOPS 32

/* One configured trusted network entry. */
struct trusted_net {
	struct net_addr net;
	struct trusted_net *next;
};

/* Result of a trusted-hop chain parsing. Pointers only reference the input
 * header buffer, no copy is performed during the hot path.
 */
struct trusted_result {
	int hops;          /* total number of entries found in the chain   */
	int trusted_hops;  /* number of trailing entries stripped as trusted */
	int spoofed_hops;  /* entries on the left of the client entry        */
	int invalid_hops;  /* entries that could not be parsed as an address */
	int peer_trusted;  /* 1 when the immediate TCP peer is in the trusted list */

	/* Parsed real client address, family AF_UNSPEC when unavailable. */
	struct sockaddr_storage client;

	/* Byte offsets (relative to the input header) of the client entry,
	 * pointing at the first address byte and one past the last one. Both
	 * are zero when no client entry could be located.
	 */
	int client_off;
	int client_len;
};

#endif /* _HAPROXY_TRUSTED_T_H */
