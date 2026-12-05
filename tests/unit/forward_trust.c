#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdint.h>
#include <time.h>

#include <haproxy/forward_trust.h>

static int failures;
static uint64_t benchmark_sink;

#define CHECK(condition, ...)						\
	do {								\
		if (!(condition)) {					\
			printf("FAIL %s:%d: ", __FILE__, __LINE__);	\
			printf(__VA_ARGS__);				\
			printf("\n");					\
			failures++;					\
		}							\
	} while (0)

static uint64_t monotonic_ns(void)
{
	struct timespec timestamp;

	clock_gettime(CLOCK_MONOTONIC, &timestamp);
	return (uint64_t)timestamp.tv_sec * 1000000000ULL +
	       (uint64_t)timestamp.tv_nsec;
}

static void test_empty_chain(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	int rc;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_chain_init(&chain);

	rc = ftb_check_chain(&chain, &policy, &verdict);
	CHECK(rc == FTB_ERR_EMPTY_CHAIN, "empty chain returned %d", rc);
	CHECK(verdict.reason == FTB_ERR_EMPTY_CHAIN, "empty reason %d",
	      verdict.reason);
	CHECK(verdict.decision == FTB_DECISION_DROP, "empty decision %d",
	      verdict.decision);

	ftb_policy_reset(&policy);
}

static void test_too_many_hops(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	char identity[FTB_IDENTITY_CAPACITY];
	uint32_t hop;
	int rc;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_chain_init(&chain);

	for (hop = 1; hop <= FTB_DEFAULT_MAX_HOPS + 1; hop++) {
		snprintf(identity, sizeof(identity), "proxy-%02u", hop);
		CHECK(ftb_policy_add_identity(&policy, identity),
		      "add policy identity %s failed", identity);
		CHECK(ftb_chain_add(&chain, hop, identity) == FTB_OK,
		      "add chain hop %u failed", hop);
	}

	rc = ftb_check_chain(&chain, &policy, &verdict);
	CHECK(rc == FTB_ERR_TOO_MANY_HOPS, "33-hop chain returned %d", rc);
	CHECK(verdict.reason == FTB_ERR_TOO_MANY_HOPS, "too-many reason %d",
	      verdict.reason);
	CHECK(verdict.decision == FTB_DECISION_DROP, "too-many decision %d",
	      verdict.decision);
	CHECK(verdict.failed_order == 33, "failed order %u",
	      verdict.failed_order);
	CHECK(verdict.failed_index == 32, "failed index %u",
	      verdict.failed_index);
	CHECK(verdict.checked_hops == 32, "checked hops %u",
	      verdict.checked_hops);

	ftb_policy_reset(&policy);
}

static void test_unknown_middle_identity(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	int rc;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_policy_add_identity(&policy, "edge-1");
	ftb_policy_add_identity(&policy, "edge-3");
	ftb_chain_init(&chain);

	CHECK(ftb_chain_add(&chain, 1, "edge-1") == FTB_OK, "add hop 1");
	CHECK(ftb_chain_add(&chain, 2, "rogue-middle") == FTB_OK, "add hop 2");
	CHECK(ftb_chain_add(&chain, 3, "edge-3") == FTB_OK, "add hop 3");
	chain.hops[1].trusted = 1;

	rc = ftb_check_chain(&chain, &policy, &verdict);
	CHECK(rc == FTB_ERR_UNKNOWN_IDENTITY, "unknown middle returned %d", rc);
	CHECK(verdict.reason == FTB_ERR_UNKNOWN_IDENTITY, "unknown reason %d",
	      verdict.reason);
	CHECK(verdict.decision == FTB_DECISION_DROP, "unknown decision %d",
	      verdict.decision);
	CHECK(verdict.failed_order == 2, "failed order %u",
	      verdict.failed_order);
	CHECK(verdict.failed_index == 1, "failed index %u",
	      verdict.failed_index);
	CHECK(verdict.trusted_hops == 1, "trusted hops %u",
	      verdict.trusted_hops);
	CHECK(chain.hops[0].trusted == 1, "first hop marker not evaluated");
	CHECK(chain.hops[1].trusted == 0, "claimed trusted marker accepted");
	CHECK(chain.hops[2].trusted == 0, "later hop evaluated after stop");

	ftb_policy_reset(&policy);
}

static void test_duplicate_hop(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	int rc;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_policy_add_identity(&policy, "edge-a");
	ftb_policy_add_identity(&policy, "proxy-b");
	ftb_chain_init(&chain);

	CHECK(ftb_chain_add(&chain, 1, "edge-a") == FTB_OK, "add hop 1");
	CHECK(ftb_chain_add(&chain, 2, "proxy-b") == FTB_OK, "add hop 2");
	CHECK(ftb_chain_add(&chain, 2, "proxy-b") == FTB_OK, "add duplicate");

	rc = ftb_check_chain(&chain, &policy, &verdict);
	CHECK(rc == FTB_ERR_DUPLICATE_HOP, "duplicate returned %d", rc);
	CHECK(verdict.reason == FTB_ERR_DUPLICATE_HOP, "duplicate reason %d",
	      verdict.reason);
	CHECK(verdict.decision == FTB_DECISION_DROP, "duplicate decision %d",
	      verdict.decision);
	CHECK(verdict.failed_order == 2, "duplicate order %u",
	      verdict.failed_order);
	CHECK(verdict.failed_index == 2, "duplicate index %u",
	      verdict.failed_index);

	ftb_policy_reset(&policy);
}

static void test_valid_32_hops(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	char identity[FTB_IDENTITY_CAPACITY];
	uint32_t hop;
	int rc;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_chain_init(&chain);

	for (hop = 1; hop <= FTB_DEFAULT_MAX_HOPS; hop++) {
		snprintf(identity, sizeof(identity), "proxy-%02u", hop);
		CHECK(ftb_policy_add_identity(&policy, identity),
		      "add policy identity %s", identity);
		CHECK(ftb_chain_add(&chain, hop, identity) == FTB_OK,
		      "add valid hop %u", hop);
	}

	rc = ftb_check_chain(&chain, &policy, &verdict);
	CHECK(rc == FTB_OK, "valid 32-hop chain returned %d (%s)", rc,
	      ftb_reason_name(verdict.reason));
	CHECK(verdict.decision == FTB_DECISION_ALLOW, "valid decision %d",
	      verdict.decision);
	CHECK(verdict.checked_hops == 32, "checked %u", verdict.checked_hops);
	CHECK(verdict.trusted_hops == 32, "trusted %u", verdict.trusted_hops);
	for (hop = 0; hop < FTB_DEFAULT_MAX_HOPS; hop++)
		CHECK(chain.hops[hop].trusted == 1, "hop %u marker", hop + 1);

	ftb_policy_reset(&policy);
}

static void test_additional_boundaries(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;

	ftb_policy_init(&policy, 4);
	ftb_policy_add_identity(&policy, "edge");
	ftb_chain_init(&chain);
	CHECK(ftb_chain_add(&chain, FTB_MAX_HOPS + 1, "edge") ==
	      FTB_ERR_BAD_ORDER, "order above chain capacity accepted");
	CHECK(ftb_chain_add(&chain, 0, "edge") == FTB_ERR_BAD_ORDER,
	      "zero order accepted");
	CHECK(ftb_chain_add_len(&chain, 1, "", 0) == FTB_ERR_EMPTY_IDENTITY,
	      "empty identity accepted");
	CHECK(ftb_chain_add(&chain, 1, "edge") == FTB_OK,
	      "valid identity add failed");
	ftb_chain_init(&chain);
	CHECK(ftb_chain_add(&chain, 33, "edge") == FTB_OK,
	      "policy-scale order could not be stored");
	CHECK(ftb_check_chain(&chain, &policy, &verdict) ==
	      FTB_ERR_TOO_MANY_HOPS, "order above policy accepted");

	ftb_chain_init(&chain);
	CHECK(ftb_chain_add(&chain, 1, "edge") == FTB_OK, "edge add");
	chain.hops[0].identity[0] = '\0';
	CHECK(ftb_check_chain(&chain, &policy, &verdict) ==
	      FTB_ERR_EMPTY_IDENTITY, "cleared identity accepted");

	ftb_policy_reset(&policy);
}

static void benchmark_32_hops(void)
{
	struct ftb_policy policy = {0};
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	char identity[FTB_IDENTITY_CAPACITY];
	uint32_t hop;
	unsigned int iteration;
	const unsigned int iterations = 200000;
	uint64_t start;
	uint64_t elapsed;
	double average_ns;

	ftb_policy_init(&policy, FTB_DEFAULT_MAX_HOPS);
	ftb_chain_init(&chain);
	for (hop = 1; hop <= FTB_DEFAULT_MAX_HOPS; hop++) {
		snprintf(identity, sizeof(identity), "proxy-%02u", hop);
		ftb_policy_add_identity(&policy, identity);
		ftb_chain_add(&chain, hop, identity);
	}

	for (iteration = 0; iteration < 1000; iteration++)
		ftb_check_chain(&chain, &policy, &verdict);

	start = monotonic_ns();
	for (iteration = 0; iteration < iterations; iteration++) {
		if (ftb_check_chain(&chain, &policy, &verdict) != FTB_OK) {
			printf("FAIL benchmark check returned %d\n",
			       verdict.reason);
			failures++;
			break;
		}
		benchmark_sink += verdict.trusted_hops;
	}
	elapsed = monotonic_ns() - start;
	average_ns = (double)elapsed / (double)iterations;

	printf("BENCH 32 hops iterations=%u total_ns=%llu average_ns=%.2f "
	       "limit_ns=20000.00 result=%s sink=%llu\n",
	       iterations, (unsigned long long)elapsed, average_ns,
	       average_ns <= 20000.0 ? "PASS" : "FAIL",
	       (unsigned long long)benchmark_sink);
	CHECK(average_ns <= 20000.0,
	      "32-hop judgment average %.2f ns exceeds 20 us", average_ns);

	ftb_policy_reset(&policy);
}

int main(void)
{
	test_empty_chain();
	test_too_many_hops();
	test_unknown_middle_identity();
	test_duplicate_hop();
	test_valid_32_hops();
	test_additional_boundaries();
	benchmark_32_hops();

	if (failures != 0) {
		printf("forward_trust tests failed: %d\n", failures);
		return 1;
	}

	printf("forward_trust tests passed\n");
	return 0;
}
