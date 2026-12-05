#ifndef _HAPROXY_FORWARD_TRUST_T_H
#define _HAPROXY_FORWARD_TRUST_T_H

#include <stdint.h>

#define FTB_DEFAULT_MAX_HOPS 32U
#define FTB_MAX_HOPS 64U
#define FTB_MAX_IDENTITY_LEN 128U
#define FTB_IDENTITY_CAPACITY (FTB_MAX_IDENTITY_LEN + 1U)

enum ftb_reason {
	FTB_OK = 0,
	FTB_ERR_EMPTY_CHAIN,
	FTB_ERR_TOO_MANY_HOPS,
	FTB_ERR_UNKNOWN_IDENTITY,
	FTB_ERR_DUPLICATE_HOP,
	FTB_ERR_BAD_ORDER,
	FTB_ERR_EMPTY_IDENTITY,
	FTB_ERR_IDENTITY_TOO_LONG,
	FTB_ERR_INVALID_POLICY,
};

enum ftb_decision {
	FTB_DECISION_ALLOW = 0,
	FTB_DECISION_DROP = 1,
};

struct ftb_hop {
	uint32_t order;
	char identity[FTB_IDENTITY_CAPACITY];
	uint8_t trusted;
};

struct ftb_chain {
	uint32_t count;
	struct ftb_hop hops[FTB_MAX_HOPS];
};

struct ftb_identity {
	char *name;
	size_t length;
};

struct ftb_policy {
	uint32_t max_hops;
	struct ftb_identity *identities;
	uint32_t identity_count;
	uint32_t identity_capacity;
};

struct ftb_verdict {
	enum ftb_reason reason;
	enum ftb_decision decision;
	uint32_t checked_hops;
	uint32_t trusted_hops;
	uint32_t failed_order;
	uint32_t failed_index;
};

#endif
