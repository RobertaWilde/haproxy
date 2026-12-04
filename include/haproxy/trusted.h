/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Trusted forwarders ("trusted" section) and trusted-hop parsing engine.
 */
#ifndef _HAPROXY_TRUSTED_H
#define _HAPROXY_TRUSTED_H

#include <sys/socket.h>

#include <haproxy/api.h>
#include <haproxy/trusted-t.h>

/* Global list of configured trusted networks. Parsed from the "trusted"
 * section, read-only after configuration finalization.
 */
extern struct trusted_net *trusted_networks;

/* Returns non-zero if address <addr> belongs to one of the configured
 * trusted networks.
 */
int trusted_addr_match(const struct sockaddr_storage *addr);

/* Parse the forwarding chain carried in the <len> bytes at <str>. The chain
 * is walked from right to left: every trailing entry whose address matches a
 * configured trusted network is stripped, the first non-trusted entry is
 * reported as the real client, and entries further left are counted as
 * spoofed/untrusted. <peer> is the actual connection source of the immediate
 * sender; when it is not trusted, no header entry can be trusted at all.
 * The result is written to <res>. The function never allocates memory and
 * only references the input buffer through offsets.
 */
void trusted_parse_chain(const char *str, size_t len,
                         const struct sockaddr_storage *peer,
                         struct trusted_result *res);

/* Append a network specification (e.g. "10.0.0.0/8", "2001:db8::/32" or a
 * plain address) to the trusted list. Returns 1 on success, 0 on parse
 * error. Used by the configuration parser.
 */
int trusted_add_network(const char *spec);

/* Free all configured trusted networks. Used on configuration rollback. */
void trusted_deinit(void);

/* Render the human readable explanation of <res> into the dynamically
 * allocated <out> string. Returns 1 on success, 0 on allocation failure.
 */
int trusted_result_explain(const struct trusted_result *res, char **out);

#endif /* _HAPROXY_TRUSTED_H */
