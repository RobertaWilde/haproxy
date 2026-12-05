#define _GNU_SOURCE

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <haproxy/action.h>
#include <haproxy/api.h>
#include <haproxy/cfgparse.h>
#include <haproxy/chunk.h>
#include <haproxy/http_ana.h>
#include <haproxy/http_fetch.h>
#include <haproxy/http_htx.h>
#include <haproxy/http_rules.h>
#include <haproxy/init.h>
#include <haproxy/sample.h>
#include <haproxy/sc_strm.h>
#include <haproxy/session.h>
#include <haproxy/stconn.h>
#include <haproxy/stream.h>
#include <haproxy/tools.h>
#include <haproxy/forward_trust.h>

#define FTB_DEFAULT_HEADER "X-Forwarded-Trust-Chain"

static struct ftb_policy ftb_policy = {
	.max_hops = FTB_DEFAULT_MAX_HOPS,
};

static void ftb_policy_deinit(void)
{
	ftb_policy_reset(&ftb_policy);
}

REGISTER_POST_DEINIT(ftb_policy_deinit);

static int cfg_parse_ftb_max_hops(char **args, int section_type,
				   struct proxy *curpx,
				   const struct proxy *defpx,
				   const char *file, int line, char **err)
{
	char *end;
	long value;

	if (too_many_args(1, args, err, NULL))
		return -1;
	if (args[1] == NULL) {
		memprintf(err, "'%s' expects a hop count between 1 and %u",
			  args[0], FTB_MAX_HOPS);
		return -1;
	}

	errno = 0;
	value = strtol(args[1], &end, 10);
	if (errno != 0 || *end != '\0' || value < 1 ||
	    value > (long)FTB_MAX_HOPS) {
		memprintf(err, "'%s' expects a hop count between 1 and %u",
			  args[0], FTB_MAX_HOPS);
		return -1;
	}

	ftb_policy.max_hops = (uint32_t)value;
	return 0;
}

static int cfg_parse_ftb_proxy(char **args, int section_type,
			       struct proxy *curpx,
			       const struct proxy *defpx,
			       const char *file, int line, char **err)
{
	if (too_many_args(1, args, err, NULL))
		return -1;
	if (args[1] == NULL || *args[1] == '\0') {
		memprintf(err, "'%s' expects a proxy identity", args[0]);
		return -1;
	}

	if (!ftb_policy_add_identity(&ftb_policy, args[1])) {
		memprintf(err, "'%s %s' is not a valid proxy identity "
			      "(maximum length %u)", args[0], args[1],
			      FTB_MAX_IDENTITY_LEN);
		return -1;
	}
	return 0;
}

static struct cfg_kw_list ftb_cfg_kws = {ILH, {
	{ CFG_GLOBAL, "forward-trust-max-hops", cfg_parse_ftb_max_hops },
	{ CFG_GLOBAL, "forward-trust-proxy", cfg_parse_ftb_proxy },
	{ 0, NULL, NULL },
}};

INITCALL1(STG_REGISTER, cfg_register_keywords, &ftb_cfg_kws);

static void ftb_skip_ows(const char **cursor, const char *end)
{
	while (*cursor < end &&
	       (**cursor == ' ' || **cursor == '\t'))
		(*cursor)++;
}

static int ftb_parse_chain_records(const char *input, size_t input_len,
				   struct ftb_chain *chain,
				   struct ftb_verdict *verdict)
{
	const char *cursor = input;
	const char *end = input + input_len;

	while (cursor < end) {
		const char *record_start = cursor;
		const char *record_end;
		const char *order_cursor;
		const char *identity_start;
		const char *identity_end;
		uint64_t order_value = 0;
		unsigned int digit_count = 0;
		int add_result;

		while (cursor < end && *cursor != ';' && *cursor != ',')
			cursor++;
		record_end = cursor;

		while (record_end > record_start &&
		       (record_end[-1] == ' ' || record_end[-1] == '\t'))
			record_end--;
		ftb_skip_ows(&record_start, record_end);

		if (record_start < record_end) {
			order_cursor = record_start;
			while (order_cursor < record_end &&
			       *order_cursor >= '0' && *order_cursor <= '9') {
				order_value = order_value * 10 +
					      (uint64_t)(*order_cursor - '0');
				digit_count++;
				order_cursor++;
				if (order_value > FTB_MAX_HOPS)
					break;
			}

			if (digit_count == 0 || order_cursor >= record_end ||
			    (*order_cursor != '=' && *order_cursor != ':') ||
			    order_value == 0 ||
			    order_value > FTB_MAX_HOPS) {
				verdict->reason = FTB_ERR_BAD_ORDER;
				verdict->decision = FTB_DECISION_DROP;
				verdict->failed_index = chain->count;
				return FTB_ERR_BAD_ORDER;
			}

			order_cursor++;
			identity_start = order_cursor;
			identity_end = record_end;
			ftb_skip_ows(&identity_start, identity_end);
			while (identity_end > identity_start &&
			       (identity_end[-1] == ' ' ||
				identity_end[-1] == '\t'))
				identity_end--;

			if (identity_start >= identity_end) {
				verdict->reason = FTB_ERR_EMPTY_IDENTITY;
				verdict->decision = FTB_DECISION_DROP;
				verdict->failed_order = (uint32_t)order_value;
				verdict->failed_index = chain->count;
				return FTB_ERR_EMPTY_IDENTITY;
			}

			add_result = ftb_chain_add_len(
				chain, (uint32_t)order_value,
				identity_start,
				(size_t)(identity_end - identity_start));
			if (add_result != FTB_OK) {
				verdict->reason = (enum ftb_reason)add_result;
				verdict->decision = FTB_DECISION_DROP;
				verdict->failed_order = (uint32_t)order_value;
				verdict->failed_index = chain->count;
				return add_result;
			}
		}

		if (cursor >= end)
			break;
		cursor++;
	}

	return FTB_OK;
}

static int ftb_evaluate_sample(struct sample *smp,
			       const char *header_name,
			       struct ftb_chain *chain,
			       struct ftb_verdict *verdict)
{
	struct ist value;
	struct channel *channel;
	struct htx *htx;
	struct http_hdr_ctx context;
	int result;

	memset(&value, 0, sizeof(value));
	ftb_chain_init(chain);
	memset(verdict, 0, sizeof(*verdict));
	verdict->decision = FTB_DECISION_DROP;

	if (smp->strm == NULL) {
		verdict->reason = FTB_ERR_EMPTY_CHAIN;
		return FTB_ERR_EMPTY_CHAIN;
	}

	channel = &smp->strm->req;
	htx = smp_prefetch_htx(smp, channel, NULL, 1);
	if (htx == NULL) {
		verdict->reason = FTB_ERR_EMPTY_CHAIN;
		return FTB_ERR_EMPTY_CHAIN;
	}

	memset(&context, 0, sizeof(context));
	while (http_find_header(htx, ist(header_name), &context, 1)) {
		value = htx_get_blk_value(htx, context.blk);
		result = ftb_parse_chain_records(istptr(value), istlen(value),
						 chain, verdict);
		if (result != FTB_OK)
			return result;
	}

	return ftb_check_chain(chain, &ftb_policy, verdict);
}

static void ftb_drop_request(struct stream *stream, struct session *session)
{
	sc_must_kill_conn(stream->scf);
	stream_abort(stream);
	stream->req.analysers &= AN_REQ_FLT_END;
	stream->res.analysers &= AN_RES_FLT_END;

	if (stream->be_tgcounters != NULL)
		_HA_ATOMIC_INC(&stream->be_tgcounters->denied_req);
	if (session->fe_tgcounters != NULL)
		_HA_ATOMIC_INC(&session->fe_tgcounters->denied_req);
	if (session->li_tgcounters != NULL)
		_HA_ATOMIC_INC(&session->li_tgcounters->denied_req);

	if (!(stream->flags & SF_ERR_MASK))
		stream->flags |= SF_ERR_PRXCOND;
	if (!(stream->flags & SF_FINST_MASK))
		stream->flags |= SF_FINST_R;
}

static enum act_return ftb_http_action_check(struct act_rule *rule,
					     struct proxy *proxy,
					     struct session *session,
					     struct stream *stream, int flags)
{
	struct sample sample;
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	const char *header_name;
	int result;

	header_name = rule->arg.act.p[0] != NULL ?
		      (const char *)rule->arg.act.p[0] :
		      FTB_DEFAULT_HEADER;

	memset(&sample, 0, sizeof(sample));
	sample.strm = stream;
	sample.opt = SMP_OPT_DIR_REQ | SMP_OPT_FINAL;

	result = ftb_evaluate_sample(&sample, header_name, &chain, &verdict);
	if (result == FTB_OK)
		return ACT_RET_CONT;

	ftb_drop_request(stream, session);
	return ACT_RET_ABRT;
}

static void ftb_release_action(struct act_rule *rule)
{
	free(rule->arg.act.p[0]);
	rule->arg.act.p[0] = NULL;
}

static enum act_parse_ret ftb_parse_http_check(const char **args,
					       int *current_arg,
					       struct proxy *proxy,
					       struct act_rule *rule,
					       char **error)
{
	rule->action = ACT_CUSTOM;
	rule->action_ptr = ftb_http_action_check;
	rule->release_ptr = ftb_release_action;

	if (args[*current_arg] != NULL && *args[*current_arg] != '\0' &&
	    strcmp(args[*current_arg], "header") == 0) {
		if (args[*current_arg + 1] == NULL ||
		    *args[*current_arg + 1] == '\0' ||
		    strcmp(args[*current_arg + 1], "if") == 0 ||
		    strcmp(args[*current_arg + 1], "unless") == 0) {
			memprintf(error,
				  "'forward-trust-check header' expects a header name");
			return ACT_RET_PRS_ERR;
		}

		rule->arg.act.p[0] = strdup(args[*current_arg + 1]);
		if (rule->arg.act.p[0] == NULL) {
			memprintf(error, "out of memory while parsing "
					 "'forward-trust-check'");
			return ACT_RET_PRS_ERR;
		}
		*current_arg += 2;
	} else if (args[*current_arg] != NULL && *args[*current_arg] != '\0') {
		memprintf(error,
			  "'forward-trust-check' expects optional 'header <name>'");
		return ACT_RET_PRS_ERR;
	}

	return ACT_RET_PRS_OK;
}

static struct action_kw_list ftb_http_req_actions = {ILH, {
	{ "forward-trust-check", ftb_parse_http_check, 0 },
	{ /* END */ },
}};

INITCALL1(STG_REGISTER, http_req_keywords_register,
	  &ftb_http_req_actions);

static int ftb_smp_fetch_result(const struct arg *args,
				struct sample *sample, const char *keyword,
				void *private)
{
	struct ftb_chain chain;
	struct ftb_verdict verdict;
	struct buffer *output;
	const char *text;

	ftb_evaluate_sample(sample, FTB_DEFAULT_HEADER, &chain, &verdict);

	if (strcmp(keyword, "forward_trust_reason") == 0 ||
	    strcmp(keyword, "forward_trust_decision") == 0) {
		if (strcmp(keyword, "forward_trust_reason") == 0)
			text = ftb_reason_name(verdict.reason);
		else
			text = ftb_decision_name(verdict.decision);

		output = get_trash_chunk();
		if (output == NULL)
			return 0;
		chunk_reset(output);
		if (!chunk_strcat(output, text))
			return 0;

		sample->data.type = SMP_T_STR;
		sample->data.u.str = *output;
		sample->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
		return 1;
	}

	sample->data.type = SMP_T_SINT;
	if (strcmp(keyword, "forward_trust_hops") == 0)
		sample->data.u.sint = chain.count;
	else if (strcmp(keyword, "forward_trust_trusted_hops") == 0)
		sample->data.u.sint = verdict.trusted_hops;
	else if (strcmp(keyword, "forward_trust_failed_order") == 0)
		sample->data.u.sint = verdict.failed_order;
	else
		return 0;

	sample->flags = SMP_F_VOL_HDR | SMP_F_MAY_CHANGE;
	return 1;
}

static struct sample_fetch_kw_list ftb_sample_fetches = {ILH, {
	{ "forward_trust_reason", ftb_smp_fetch_result, 0, NULL,
	  SMP_T_STR, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "forward_trust_decision", ftb_smp_fetch_result, 0, NULL,
	  SMP_T_STR, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "forward_trust_hops", ftb_smp_fetch_result, 0, NULL,
	  SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "forward_trust_trusted_hops", ftb_smp_fetch_result, 0, NULL,
	  SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ "forward_trust_failed_order", ftb_smp_fetch_result, 0, NULL,
	  SMP_T_SINT, SMP_USE_HRQHP | SMP_USE__MAY_ALIAS },
	{ /* END */ },
}};

INITCALL1(STG_REGISTER, sample_register_fetches, &ftb_sample_fetches);
