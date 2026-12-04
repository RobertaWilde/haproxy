/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Configuration parser for the "trusted" section.
 *
 * A "trusted" section enumerates the addresses and networks of the proxies
 * that are allowed to append entries to forwarding headers (e.g.
 * X-Forwarded-For):
 *
 *   trusted
 *       address 127.0.0.0/8
 *       address 10.0.0.0/8
 *       address 2001:db8::/32
 *
 * A bare entry without the "address" keyword is accepted as well so that the
 * section can read a plain list of CIDR specifications.
 */

#define _GNU_SOURCE

#include <haproxy/api.h>
#include <haproxy/cfgparse.h>
#include <haproxy/errors.h>
#include <haproxy/init.h>
#include <haproxy/trusted.h>

int cfg_parse_trusted(const char *file, int linenum, char **args, int kwm)
{
	int err_code = 0;

	if (strcmp(args[0], "trusted") == 0) {
		/* Section header line, nothing to do. */
		return 0;
	}

	if (strcmp(args[0], "address") == 0) {
		if (!*args[1]) {
			ha_alert("parsing [%s:%d] : '%s' expects an <address>[/<mask>] argument.\n",
			         file, linenum, args[0]);
			err_code |= ERR_ALERT | ERR_FATAL;
			goto out;
		}

		if (!trusted_add_network(args[1])) {
			ha_alert("parsing [%s:%d] : '%s %s' is not a valid IPv4/IPv6 address or network.\n",
			         file, linenum, args[0], args[1]);
			err_code |= ERR_ALERT | ERR_FATAL;
			goto out;
		}
	}
	else if (strcmp(args[0], "name") == 0) {
		/* Trusted names (DNS/DHCP hostnames) are parsed but not used by
		 * the address-only chain engine; keep the keyword reserved so a
		 * future extension does not break existing configurations.
		 */
		if (!*args[1]) {
			ha_alert("parsing [%s:%d] : '%s' expects a name argument.\n",
			         file, linenum, args[0]);
			err_code |= ERR_ALERT | ERR_FATAL;
			goto out;
		}
	}
	else if (*args[0]) {
		/* Bare address/CIDR line, for simple flat lists. */
		if (trusted_add_network(args[0]))
			goto out;

		ha_alert("parsing [%s:%d] : unknown keyword '%s' in 'trusted' section, expects 'address <network>' or a bare network.\n",
		         file, linenum, args[0]);
		err_code |= ERR_ALERT | ERR_FATAL;
	}

 out:
	return err_code;
}

REGISTER_CONFIG_SECTION("trusted", cfg_parse_trusted, NULL);
REGISTER_POST_DEINIT(trusted_deinit);

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
