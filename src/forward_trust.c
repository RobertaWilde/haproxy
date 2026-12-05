#include <stdlib.h>
#include <string.h>

#include <haproxy/forward_trust.h>

static int ftb_compare_identity(const char *identity, size_t length,
				const struct ftb_identity *configured)
{
	size_t common;
	int result;

	common = length < configured->length ? length : configured->length;
	result = memcmp(identity, configured->name, common);
	if (result != 0)
		return result;

	if (length == configured->length)
		return 0;
	return length < configured->length ? -1 : 1;
}

static size_t ftb_bounded_length(const char *identity, size_t capacity)
{
	size_t length = 0;

	while (length < capacity && identity[length] != '\0')
		length++;
	return length;
}

int ftb_policy_init(struct ftb_policy *policy, uint32_t max_hops)
{
	if (policy == NULL || max_hops == 0 || max_hops > FTB_MAX_HOPS)
		return 0;

	memset(policy, 0, sizeof(*policy));
	policy->max_hops = max_hops;
	return 1;
}

int ftb_policy_add_identity(struct ftb_policy *policy, const char *identity)
{
	size_t length;
	uint32_t left;
	uint32_t right;
	uint32_t middle;
	uint32_t position;
	size_t new_capacity;
	struct ftb_identity *new_identities;
	char *copy;

	if (policy == NULL || identity == NULL)
		return 0;

	length = strlen(identity);
	if (length == 0 || length > FTB_MAX_IDENTITY_LEN)
		return 0;

	left = 0;
	right = policy->identity_count;
	while (left < right) {
		middle = left + (right - left) / 2;
		if (ftb_compare_identity(identity, length,
					 &policy->identities[middle]) <= 0)
			right = middle;
		else
			left = middle + 1;
	}

	if (left < policy->identity_count &&
	    ftb_compare_identity(identity, length,
				 &policy->identities[left]) == 0)
		return 1;

	if (policy->identity_count == policy->identity_capacity) {
		new_capacity = policy->identity_capacity ?
			(size_t)policy->identity_capacity * 2 : 8;
		if (new_capacity > UINT32_MAX)
			return 0;

		new_identities = realloc(policy->identities,
					 new_capacity * sizeof(*new_identities));
		if (new_identities == NULL)
			return 0;

		policy->identities = new_identities;
		policy->identity_capacity = (uint32_t)new_capacity;
	}

	position = left;
	if (position < policy->identity_count) {
		memmove(&policy->identities[position + 1],
			&policy->identities[position],
			(policy->identity_count - position) *
			sizeof(*policy->identities));
	}

	copy = malloc(length + 1);
	if (copy == NULL)
		return 0;

	memcpy(copy, identity, length);
	copy[length] = '\0';
	policy->identities[position].name = copy;
	policy->identities[position].length = length;
	policy->identity_count++;
	return 1;
}

void ftb_policy_reset(struct ftb_policy *policy)
{
	uint32_t index;

	if (policy == NULL)
		return;

	for (index = 0; index < policy->identity_count; index++)
		free(policy->identities[index].name);
	free(policy->identities);
	memset(policy, 0, sizeof(*policy));
}

int ftb_policy_contains_identity(const struct ftb_policy *policy,
				const char *identity, size_t length)
{
	uint32_t left;
	uint32_t right;
	uint32_t middle;

	if (policy == NULL || identity == NULL || length == 0)
		return 0;

	left = 0;
	right = policy->identity_count;
	while (left < right) {
		middle = left + (right - left) / 2;
		if (ftb_compare_identity(identity, length,
					 &policy->identities[middle]) < 0)
			right = middle;
		else if (ftb_compare_identity(identity, length,
					       &policy->identities[middle]) > 0)
			left = middle + 1;
		else
			return 1;
	}

	return 0;
}

void ftb_chain_init(struct ftb_chain *chain)
{
	if (chain != NULL)
		memset(chain, 0, sizeof(*chain));
}

int ftb_chain_add_len(struct ftb_chain *chain, uint32_t order,
		      const char *identity, size_t length)
{
	struct ftb_hop *hop;

	if (chain == NULL || identity == NULL)
		return FTB_ERR_INVALID_POLICY;
	if (chain->count >= FTB_MAX_HOPS)
		return FTB_ERR_TOO_MANY_HOPS;
	if (order == 0 || order > FTB_MAX_HOPS)
		return FTB_ERR_BAD_ORDER;
	if (length == 0)
		return FTB_ERR_EMPTY_IDENTITY;
	if (length > FTB_MAX_IDENTITY_LEN)
		return FTB_ERR_IDENTITY_TOO_LONG;

	hop = &chain->hops[chain->count];
	memset(hop, 0, sizeof(*hop));
	hop->order = order;
	memcpy(hop->identity, identity, length);
	hop->identity[length] = '\0';
	hop->trusted = 0;
	chain->count++;
	return FTB_OK;
}

int ftb_chain_add(struct ftb_chain *chain, uint32_t order, const char *identity)
{
	size_t length;

	if (identity == NULL)
		return FTB_ERR_EMPTY_IDENTITY;
	length = strlen(identity);
	return ftb_chain_add_len(chain, order, identity, length);
}

int ftb_check_chain(struct ftb_chain *chain, const struct ftb_policy *policy,
		    struct ftb_verdict *verdict)
{
	uint64_t seen_orders = 0;
	uint32_t index;
	struct ftb_hop *hop;
	size_t identity_length;

	if (verdict == NULL)
		return FTB_ERR_INVALID_POLICY;

	memset(verdict, 0, sizeof(*verdict));
	verdict->decision = FTB_DECISION_DROP;

	if (chain == NULL || policy == NULL ||
	    policy->max_hops == 0 || policy->max_hops > FTB_MAX_HOPS) {
		verdict->reason = FTB_ERR_INVALID_POLICY;
		return FTB_ERR_INVALID_POLICY;
	}

	if (chain->count == 0) {
		verdict->reason = FTB_ERR_EMPTY_CHAIN;
		verdict->failed_index = 0;
		return FTB_ERR_EMPTY_CHAIN;
	}

	if (chain->count > FTB_MAX_HOPS) {
		verdict->reason = FTB_ERR_TOO_MANY_HOPS;
		verdict->failed_index = FTB_MAX_HOPS;
		return FTB_ERR_TOO_MANY_HOPS;
	}

	for (index = 0; index < chain->count; index++) {
		hop = &chain->hops[index];
		verdict->failed_index = index;

		if (verdict->checked_hops >= policy->max_hops) {
			verdict->reason = FTB_ERR_TOO_MANY_HOPS;
			verdict->failed_order = hop->order;
			return FTB_ERR_TOO_MANY_HOPS;
		}
		verdict->checked_hops++;

		if (hop->order == 0 || hop->order > FTB_MAX_HOPS) {
			verdict->reason = FTB_ERR_BAD_ORDER;
			verdict->failed_order = hop->order;
			return FTB_ERR_BAD_ORDER;
		}

		if (hop->order > policy->max_hops) {
			verdict->reason = FTB_ERR_TOO_MANY_HOPS;
			verdict->failed_order = hop->order;
			return FTB_ERR_TOO_MANY_HOPS;
		}

		if ((seen_orders & (UINT64_C(1) << (hop->order - 1))) != 0) {
			verdict->reason = FTB_ERR_DUPLICATE_HOP;
			verdict->failed_order = hop->order;
			return FTB_ERR_DUPLICATE_HOP;
		}
		seen_orders |= UINT64_C(1) << (hop->order - 1);

		if (hop->identity[0] == '\0') {
			verdict->reason = FTB_ERR_EMPTY_IDENTITY;
			verdict->failed_order = hop->order;
			return FTB_ERR_EMPTY_IDENTITY;
		}

		identity_length = ftb_bounded_length(hop->identity,
						      FTB_IDENTITY_CAPACITY);
		if (identity_length == FTB_IDENTITY_CAPACITY) {
			verdict->reason = FTB_ERR_IDENTITY_TOO_LONG;
			verdict->failed_order = hop->order;
			return FTB_ERR_IDENTITY_TOO_LONG;
		}

		hop->trusted = ftb_policy_contains_identity(policy,
							     hop->identity,
							     identity_length) ? 1 : 0;
		if (!hop->trusted) {
			verdict->reason = FTB_ERR_UNKNOWN_IDENTITY;
			verdict->failed_order = hop->order;
			return FTB_ERR_UNKNOWN_IDENTITY;
		}

		verdict->trusted_hops++;
	}

	verdict->reason = FTB_OK;
	verdict->decision = FTB_DECISION_ALLOW;
	return FTB_OK;
}

const char *ftb_reason_name(enum ftb_reason reason)
{
	switch (reason) {
	case FTB_OK:
		return "ok";
	case FTB_ERR_EMPTY_CHAIN:
		return "empty-chain";
	case FTB_ERR_TOO_MANY_HOPS:
		return "too-many-hops";
	case FTB_ERR_UNKNOWN_IDENTITY:
		return "unknown-proxy-identity";
	case FTB_ERR_DUPLICATE_HOP:
		return "duplicate-hop";
	case FTB_ERR_BAD_ORDER:
		return "bad-hop-order";
	case FTB_ERR_EMPTY_IDENTITY:
		return "empty-proxy-identity";
	case FTB_ERR_IDENTITY_TOO_LONG:
		return "identity-too-long";
	case FTB_ERR_INVALID_POLICY:
		return "invalid-policy";
	default:
		return "unknown";
	}
}

const char *ftb_decision_name(enum ftb_decision decision)
{
	return decision == FTB_DECISION_ALLOW ? "allow" : "drop";
}
