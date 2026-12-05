#ifndef _HAPROXY_FORWARD_TRUST_H
#define _HAPROXY_FORWARD_TRUST_H

#include <stddef.h>

#include <haproxy/forward_trust-t.h>

int ftb_policy_init(struct ftb_policy *policy, uint32_t max_hops);
int ftb_policy_add_identity(struct ftb_policy *policy, const char *identity);
void ftb_policy_reset(struct ftb_policy *policy);
int ftb_policy_contains_identity(const struct ftb_policy *policy,
				const char *identity, size_t length);

void ftb_chain_init(struct ftb_chain *chain);
int ftb_chain_add(struct ftb_chain *chain, uint32_t order, const char *identity);
int ftb_chain_add_len(struct ftb_chain *chain, uint32_t order,
		      const char *identity, size_t length);

int ftb_check_chain(struct ftb_chain *chain, const struct ftb_policy *policy,
		    struct ftb_verdict *verdict);

const char *ftb_reason_name(enum ftb_reason reason);
const char *ftb_decision_name(enum ftb_decision decision);

#endif
