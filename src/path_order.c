/*
    path_order.c -- PathOrder: one ordered list of address family x protocol
    See PathOrder in the manual.

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

/*
   One list per node says which (address family, protocol) pairs this node may use, and in
   which order of preference. The node-wide list (tinc.conf or conf.d) applies to every
   peer; a list in hosts/<peer> applies to that peer, cut to the node-wide families
   (a listening socket serves every peer). Without any list, nothing here changes what
   tincd does: every predicate below answers "allowed" and path_order_route() "as is".

   A PathOrder line never stops tincd from starting: a machine reached over the mesh must
   not drop off it because of a list. A bad line is logged and ignored.
*/

#include "system.h"

#include "address_cache.h"
#include "conf.h"
#include "connection.h"
#include "edge.h"
#include "event.h"
#include "logger.h"
#include "net.h"
#include "net_change.h"
#include "netutl.h"
#include "node.h"
#include "path_order.h"
#include "tcp_holepunch.h"

static const char *const path_entry_names[PATH_ENTRIES] = {"udp4", "tcp4", "udp6", "tcp6"};
static const char *const path_ignored_names[] = {"", "bad", "empty", "no-listen"};

#define FAM4 1u
#define FAM6 2u

static void engine_start(void);

static path_order_t node_order;         /* the node-wide list, if node_on */
static bool node_on;
static path_ignored_t node_ignored;     /* why the node-wide line was ignored */
static int family_config;               /* addressfamily as AddressFamily set it, for path_order_ignore_node_wide() */

static unsigned entry_family(int e) {
	return (e == PATH_IPV4_UDP || e == PATH_IPV4_TCP) ? FAM4 : FAM6;
}

static unsigned sa_family_bit(int family) {
	return family == AF_INET ? FAM4 : family == AF_INET6 ? FAM6 : 0;
}

static unsigned order_families(const path_order_t *o) {
	unsigned mask = 0;

	for(int i = 0; i < o->count; i++) {
		mask |= entry_family(o->entry[i]);
	}

	return mask;
}

static bool order_has(const path_order_t *o, int e) {
	for(int i = 0; i < o->count; i++)
		if(o->entry[i] == e) {
			return true;
		}

	return false;
}

/* The families this node listens on: the node-wide list's (path_order_read_node_wide() set
   addressfamily from it), else AddressFamily's */
static unsigned node_families(void) {
	return addressfamily == AF_INET ? FAM4 : addressfamily == AF_INET6 ? FAM6 : FAM4 | FAM6;
}

/* The list in effect for n, or NULL: no PathOrder for it, tinc's own rules */
/* The default: with no PathOrder and neither
   AddressFamily ipv4/ipv6 nor a DirectPath other than udp, the order is this list. */
static const path_order_t default_order = {4, {PATH_IPV6_UDP, PATH_IPV4_UDP, PATH_IPV6_TCP, PATH_IPV4_TCP}};

/* An old option set for this pair keeps tinc's own rules under the default:
   AddressFamily ipv4/ipv6, a DirectPath other than udp, DataOverTCP, TCPOnly
   (ours or its), a UDPAddress pin, UDPKeepalive, a receiving knob (UDPPull, UDPPassive,
   TCPPull, TCPPassive) for it or node-wide. A PathOrder line still applies with them. */
static bool old_options(const node_t *n) {
	if(addressfamily != AF_UNSPEC || n->direct_path != DIRECT_PATH_UDP || n->data_over_tcp
	                || ((myself->options | n->options) & OPTION_TCPONLY)
	                || n->udp_pin.sa.sa_family != AF_UNSPEC || n->status.udp_pinned || n->udp_keepalive) {
		return true;
	}

	for(int k = 0; k < 4; k++) {
		if(n->addr_knob[k] != KNOB_UNSET || !addr_knob_default[k]) {
			return true;
		}
	}

	return false;
}

static const path_order_t *list_of(const node_t *n) {
	if(n->path_source == PATH_SOURCE_HOST) {
		return &n->path_order;
	}

	if(node_on) {
		return &node_order;
	}

	/* An old option set: tinc's own rules, the list is only shown (legacy) */
	return old_options(n) ? NULL : &default_order;
}

static bool same_list(const path_order_t *a, const path_order_t *b) {
	return a->count == b->count && !memcmp(a->entry, b->entry, a->count);
}

/* The same as it is applied now: a udp entry that loses too much is behind the other one (loss_tick).
   Not if a reload has changed the list since then. */
static const path_order_t *order_of(const node_t *n) {
	const path_order_t *list = list_of(n);
	const path_state_t *s = &n->path_state;
	return list && s->turned.count && same_list(list, &s->listed) ? &s->turned : list;
}

/* Where the entry in use is in the order, -1: none is in use, or it is not listed any more */
static int place_in_use(const path_state_t *s, const path_order_t *o) {
	for(int i = 0; s->in_use && i < o->count; i++) {
		if(o->entry[i] == s->in_use - 1) {
			return i;
		}
	}

	return -1;
}

bool parse_path_order(const char *value, path_order_t *order) {
	unsigned seen = 0;
	order->count = 0;

	for(const char *p = value; *p;) {
		while(*p == ',' || isspace((unsigned char) * p)) {
			p++;
		}

		if(!*p) {
			break;
		}

		size_t len = strcspn(p, ", \t\r\n");
		int found = -1;

		for(int e = 0; e < PATH_ENTRIES; e++)
			if(strlen(path_entry_names[e]) == len && !strncasecmp(p, path_entry_names[e], len)) {
				found = e;
			}

		if(found < 0 || (seen & (1u << found))) {
			order->count = 0;
			return false;
		}

		seen |= 1u << found;
		order->entry[order->count++] = (uint8_t)found;
		p += len;
	}

	return order->count > 0;
}

void path_order_list(const path_order_t *order, char *buf, size_t len) {
	size_t off = 0;
	buf[0] = 0;

	for(int i = 0; i < order->count && off < len; i++) {
		int r = snprintf(buf + off, len - off, "%s%s", i ? "," : "", path_entry_names[order->entry[i]]);

		if(r < 0) {
			break;
		}

		off += (size_t)r;
	}
}

/* The node-wide PathOrder; called from setup_myself_reloadable() after AddressFamily */
void path_order_read_node_wide(void) {
	engine_start();

	/* On a reload after a list that set addressfamily, and with no AddressFamily line now,
	   go back to tinc's default; otherwise addressfamily is what AddressFamily just set. */
	if(node_on && !lookup_config(&config_tree, "AddressFamily")) {
		addressfamily = AF_UNSPEC;
	}

	node_on = false;
	node_ignored = PATH_IGNORED_NONE;
	node_order.count = 0;
	family_config = addressfamily;

	const config_t *chosen = lookup_config_node_wide("PathOrder", "says how others reach this node, so it is ignored here; the node-wide list goes in tinc.conf or conf.d");

	if(!chosen) {
		myself->path_ignored = PATH_IGNORED_NONE;
		return;
	}

	if(!parse_path_order(chosen->value, &node_order)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "PathOrder = %s (%s line %d) is not a list of udp4, tcp4, udp6 and tcp6, each at most once: ignored, tinc runs as without it", chosen->value, config_where(chosen), chosen->line);
		node_ignored = PATH_IGNORED_BAD;
		myself->path_ignored = node_ignored;
		return;
	}

	node_on = true;
	myself->path_ignored = PATH_IGNORED_NONE;

	if(lookup_config(&config_tree, "AddressFamily")) {
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder replaces AddressFamily: the families are the ones the list names");
	}

	unsigned fam = order_families(&node_order);
	addressfamily = fam == FAM4 ? AF_INET : fam == FAM6 ? AF_INET6 : AF_UNSPEC;
	engine_start();

	/* On a reload the listeners stay as they are (as with AddressFamily, a restart changes
	   them): a list that none of them serves is ignored, as it was at the start */
	if(listen_sockets) {
		bool served = false;

		for(int i = 0; i < listen_sockets; i++) {
			served = served || (sa_family_bit(listen_socket[i].sa.sa.sa_family) & fam);
		}

		if(!served) {
			path_order_ignore_node_wide(PATH_IGNORED_NO_LISTEN);
		}
	}
}

bool path_order_node_wide(void) {
	return node_on;
}

/* After the listeners: none of the listen addresses was in the list's families. The caller
   loads the nodes again, so their lists are cut to AddressFamily's families. */
void path_order_ignore_node_wide(path_ignored_t why) {
	logger(DEBUG_ALWAYS, LOG_ERR, "PathOrder ignored: none of the listen addresses is in its families; tinc runs as without it");
	node_on = false;
	node_ignored = why;
	myself->path_ignored = why;
	addressfamily = family_config;
}

/* A node's own PathOrder (hosts/<name>); called from load_addr_knobs() after DirectPath */
void path_order_load_node(node_t *n, splay_tree_t *config) {
	n->path_source = PATH_SOURCE_LEGACY;
	n->path_order.count = 0;

	if(n == myself) {
		return;     /* the node-wide line, read by path_order_read_node_wide() */
	}

	n->path_ignored = PATH_IGNORED_NONE;
	char *value = NULL;

	if(get_config_string(lookup_config(config, "PathOrder"), &value)) {
		path_order_t own;

		if(!parse_path_order(value, &own)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "PathOrder = %s of %s is not a list of udp4, tcp4, udp6 and tcp6, each at most once: ignored", value, n->name);
			n->path_ignored = PATH_IGNORED_BAD;
		} else {
			/* Cut it to this node's families */
			path_order_t cut = {0};
			unsigned fam = node_families();

			for(int i = 0; i < own.count; i++)
				if(entry_family(own.entry[i]) & fam) {
					cut.entry[cut.count++] = own.entry[i];
				}

			if(!cut.count) {
				logger(DEBUG_ALWAYS, LOG_WARNING, "PathOrder = %s of %s has no entry in this node's address families: ignored", value, n->name);
				n->path_ignored = PATH_IGNORED_EMPTY;
			} else {
				if(cut.count < own.count) {
					logger(DEBUG_ALWAYS, LOG_WARNING, "PathOrder = %s of %s: the entries outside this node's address families are left out", value, n->name);
				}

				n->path_order = cut;
				n->path_source = PATH_SOURCE_HOST;
			}
		}

		free(value);
	}

	if(order_of(n)) {
		if(n->direct_path != DIRECT_PATH_UDP) {
			logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder replaces DirectPath = %s for %s", direct_path_name(n->direct_path), n->name);
		}

		n->direct_path = DIRECT_PATH_UDP;
		engine_start();
	}
}

/* Listen in this family? Only the node-wide list decides; without one, AddressFamily does as before. */
bool path_family_listed(int family) {
	return !node_on || (sa_family_bit(family) & order_families(&node_order));
}

/* A meta connection with n in this family (dial, punch)? Any entry of the family will do:
   the meta connection is always TCP. */
bool path_meta_allowed(const node_t *n, int family) {
	const path_order_t *o = order_of(n);
	unsigned bit = sa_family_bit(family);
	return !o || !bit || (bit & order_families(o));
}

/* UDP to or from n at an address of this family? */
bool path_udp_allowed(const node_t *n, int family) {
	const path_order_t *o = order_of(n);
	return !o || order_has(o, family == AF_INET ? PATH_IPV4_UDP : family == AF_INET6 ? PATH_IPV6_UDP : -1);
}

/* UDP with n at all? */
bool path_udp_any(const node_t *n) {
	const path_order_t *o = order_of(n);
	return !o || order_has(o, PATH_IPV4_UDP) || order_has(o, PATH_IPV6_UDP);
}

/* Our data inside the meta connection with n (a direct neighbour)? Only in a family with a tcp entry. */
bool path_tcp_data_allowed(const node_t *n) {
	const path_order_t *o = order_of(n);

	if(!o) {
		return true;
	}

	if(!n->connection) {
		return false;
	}

	int family = n->connection->address.sa.sa_family;

	if(!sa_family_bit(family)) {    /* a proxy command: no family of its own */
		return order_has(o, PATH_IPV4_TCP) || order_has(o, PATH_IPV6_TCP);
	}

	return order_has(o, family == AF_INET ? PATH_IPV4_TCP : PATH_IPV6_TCP);
}

/* ---- Stage 2: the order ----

   Per node, our data goes on the first entry of its list that is up:
   - a udp entry is up once a probe on its family was answered; the entry in use is kept
     alive by a probe every PATH_KEEPALIVE s and is down after PATH_DOWN s without an answer;
   - a tcp entry is up while the meta connection with the node is in its family.
   An entry earlier than the one in use (or any, while none is) that is not up is tried
   for a step of PATH_STEP s, then again PATH_RECHECK s after that step started. Entries
   later than the one in use are not probed (each probe on another family moves an old
   peer's idea of our address); when the entry in use goes down they become earlier than
   none and are tried at once.
   The meta connection is dialled family by family in the list's order (its tcp entries
   first); when it is up in a later family, the first tcp entry's family is dialled again
   every PATH_RECHECK s, and tinc's own "second connection" handling moves to it.
   A node reached only through a relay, or one without SPTPS, keeps stage 1's rules. */

static timeout_t engine_timer;

/* PATH_DOWN, or UDPDiscoveryTimeout if that is shorter; a keepalive a third of it at most */
static int down_after(void) {
	return udp_discovery_timeout > 0 && udp_discovery_timeout < PATH_DOWN ? udp_discovery_timeout : PATH_DOWN;
}

static int keepalive_every(void) {
	int third = down_after() / 3;
	return third < 1 ? 1 : third < PATH_KEEPALIVE ? third : PATH_KEEPALIVE;
}

static bool entry_udp(int e) {
	return e == PATH_IPV4_UDP || e == PATH_IPV6_UDP;
}

static bool udp_in_use(const path_state_t *s) {
	return s->in_use && entry_udp(s->in_use - 1);
}

static int entry_af(int e) {
	return entry_family(e) == FAM4 ? AF_INET : AF_INET6;
}

static int af_slot(int family) {
	return family == AF_INET ? 0 : family == AF_INET6 ? 1 : -1;
}

static long ms_since(const struct timeval *tv) {
	struct timeval d;
	timersub(&now, tv, &d);
	return d.tv_sec * 1000 + d.tv_usec / 1000;
}

static struct timeval later(int seconds) {
	struct timeval tv = now;
	tv.tv_sec += seconds;
	return tv;
}

bool path_engine_on(const node_t *n) {
	return n != myself && order_of(n) && n->status.sptps;
}

/* The node is ours to order: reachable, directly (no static relay) */
static bool engine_direct(const node_t *n) {
	return n->status.reachable && n->via == n;
}

static bool entry_up(const node_t *n, int e) {
	if(entry_udp(e)) {
		return n->path_state.udp[af_slot(entry_af(e))].up;
	}

	return n->connection && n->connection->edge && n->connection->address.sa.sa_family == entry_af(e);
}

/* Addresses of n in a family to try UDP on: its UDP address, its edges, its Address lines
   (tinc's UDP port is its TCP port). A pin or UDPPull = no: only what tinc learned.
   A name that was not answered yet has none: path_order_name_answered() calls this again. */
static void take_guesses(node_t *n, path_udp_t *u, int family, bool ask) {
	u->guesses = 0;
	u->turn = 0;
	u->name_open = false;

	if(n->address.sa.sa_family == family) {
		u->guess[u->guesses++] = n->address;
	}

	if(n->status.udp_pinned || !node_knob(n, KNOB_UDP_PULL)) {
		return;
	}

	/* LocalDiscovery: the address that n has at home. Two nodes behind one router seldom reach
	   each other by the address that the others see. Not more than one, to keep room. */
	for splay_each(edge_t, e, &n->edge_tree) {
		if(localdiscovery && e->local_address.sa.sa_family == family
		                && (!u->guesses || sockaddrcmp(&u->guess[0], &e->local_address))) {
			u->guess[u->guesses++] = e->local_address;
			break;
		}
	}

	for splay_each(edge_t, e, &n->edge_tree) {
		if(u->guesses < PATH_GUESSES && e->reverse && e->reverse->address.sa.sa_family == family) {
			u->guess[u->guesses++] = e->reverse->address;
		}
	}

	address_cache_t *cache = open_address_cache(n);
	cache->dont_ask = !ask;
	const sockaddr_t *sa;

	while(u->guesses < PATH_GUESSES && (sa = get_recent_address(cache))) {
		bool seen = false;

		for(int i = 0; i < u->guesses; i++) {
			seen = seen || !sockaddrcmp(sa, &u->guess[i]);
		}

		if(sa->sa.sa_family == family && !seen) {
			/* Not *sa: an address from an Address statement is only as long as its family needs */
			sockaddr_t *guess = &u->guess[u->guesses++];
			memset(guess, 0, sizeof(*guess));
			memcpy(guess, sa, SALEN(sa->sa));
		}
	}

	u->name_open = cache->name_open;
	close_address_cache(cache);
}

/* There is an answer to a question about a name: take the guesses again that were taken without
   it. The answer is in the memory of lookup.c now; asking again would lead here again. */
void path_order_name_answered(void) {
	for splay_each(node_t, n, &node_tree) {
		if(!path_engine_on(n)) {
			continue;
		}

		for(int f = 0; f < 2; f++) {
			path_udp_t *u = &n->path_state.udp[f];

			if(!u->name_open) {
				continue;
			}

			path_udp_t old = *u;
			take_guesses(n, u, f ? AF_INET6 : AF_INET, false);

			/* Its step is over already: make another one if there is something new to try */
			for(int i = 0; i < u->guesses && !u->stepping; i++) {
				bool seen = false;

				for(int j = 0; j < old.guesses; j++) {
					seen = seen || !sockaddrcmp(&u->guess[i], &old.guess[j]);
				}

				if(!seen) {
					u->next = now;
				}
			}
		}
	}
}

/* One probe to the address that answered last. With guess, or if there is none, one to a guess as
   well, in turn: n may be somewhere else now. The known address gets no probe less for it. If none
   is known, the first guess, the address that others see n at, stands in for it. A NAT drops our
   first probe there, until n has sent something to us, so the second must not wait for its turn. */
static void probe(node_t *n, path_udp_t *u, bool guess) {
	/* A pin wins: probes go only where it says, whatever answered from elsewhere */
	const bool known = u->known && !n->status.udp_pinned;
	const sockaddr_t *first = known ? &u->addr : u->guesses ? &u->guess[0] : NULL;

	if(first) {
		gettimeofday(&now, NULL);
		u->sent = now;
		u->repeated = u->pinged;
		u->pinged = true;
		path_send_probe(n, first);
	}

	for(int i = 0; (guess || !known) && i < u->guesses; i++) {
		const sockaddr_t *sa = &u->guess[u->turn++ % u->guesses];

		if(!sockaddrcmp(sa, first)) {
			continue;
		}

		if(known) {
			gettimeofday(&now, NULL);
			u->guess_sent = now;
			u->guess_pinged = true;
		}

		path_send_probe(n, sa);
		break;
	}
}

/* udp_ping_rtt is that of the udp entry in use: each family times its own probes, and one
   family may be tried while our data goes on the other */
static void update_rtt(node_t *n) {
	const path_state_t *s = &n->path_state;
	const int rtt = udp_in_use(s) ? s->udp[af_slot(entry_af(s->in_use - 1))].rtt : 0;

	n->udp_ping_rtt = rtt ? rtt : -1;
}

static const char *entry_name_or_none(int e) {
	return e >= 0 ? path_entry_names[e] : "none";
}

/* Entries after the one in use are no longer checked: tried again when they are needed */
static void leave_later(path_state_t *s, const path_order_t *o, int use) {
	for(int i = use + 1; i < o->count; i++) {
		if(entry_udp(o->entry[i])) {
			path_udp_t *u = &s->udp[af_slot(entry_af(o->entry[i]))];
			u->up = false;
			u->stepping = false;
			u->rtt = 0;
			u->next = now;
		}
	}
}

/* Our data goes on the first entry that is up; n->address follows a udp entry in use */
static void select_use(node_t *n, const path_order_t *o) {
	path_state_t *s = &n->path_state;
	int use = -1;

	for(int i = 0; i < o->count && use < 0; i++) {
		if(entry_up(n, o->entry[i])) {
			use = i;
		}
	}

	const int was = s->in_use - 1;
	const int is = use >= 0 ? o->entry[use] : -1;

	if(use >= 0 && entry_udp(o->entry[use])) {
		path_udp_t *u = &s->udp[af_slot(entry_af(o->entry[use]))];

		/* Another address, or another family: update_node_udp() restarts the MTU probing */
		if(sockaddrcmp(&n->address, &u->addr)) {
			update_node_udp(n, &u->addr);
		}

		/* Its own packet can have put another address into this entry: that one has to answer first */
		n->status.udp_confirmed = !n->udp_moved;
	} else if(udp_in_use(s)) {
		n->status.udp_confirmed = false;
	}

	if(is == was) {
		return;
	}

	if(use >= 0) {
		leave_later(s, o, use);
	}

	if(s->lost.tv_sec) {
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: data to %s now on %s (was %s), %ld.%03ld s after that went down", n->name, entry_name_or_none(is), entry_name_or_none(was), ms_since(&s->lost) / 1000, ms_since(&s->lost) % 1000);
	} else {
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: data to %s now on %s (was %s)", n->name, entry_name_or_none(is), entry_name_or_none(was));
	}

	s->lost.tv_sec = 0;
	s->in_use = (uint8_t)(is + 1);
	update_rtt(n);
}

/* The address that n's own packet named has answered: no need to wait for the next tick */
void path_udp_proven(node_t *n) {
	if(engine_direct(n)) {
		select_use(n, order_of(n));
	}
}

/* Is the way in use still there? Do not wait for the answer with our data. */
static void doubt(node_t *n, path_udp_t *u) {
	timerclear(&u->asked);
	u->up = false;
	u->rtt = 0;
	u->step = now;
	n->path_state.lost = now;

	if(engine_direct(n)) {
		udp_unconfirm(n);
		select_use(n, order_of(n));
	}

	/* Without a key, or without traffic, the next step begins when there is some */
	if(!udp_discovery || !n->status.validkey || n->path_state.idle) {
		u->stepping = false;
		u->next = now;
		return;
	}

	take_guesses(n, u, u->addr.sa.sa_family, false);
	u->stepping = true;
	u->next = later(PATH_RECHECK);
	probe(n, u, true);
}

#define DOUBT_AFTER 250                 /* milliseconds in which an address in a home net has to answer after a change */
#define DOUBT_EVERY 100                 /* milliseconds between two looks; until then each one asks again, as one probe can get lost */
#define DOUBT_TIME 5                    /* seconds in which we wait for a relay that works */

static timeout_t doubt_timer;

/* The addresses we asked and that did not answer: go over the relay, unless that is not sure to live itself.
   Then our data stays where it is: if we are still at home that way works, and if not neither does. */
static void doubt_handler(void *data) {
	(void)data;
	bool again = false;

	for splay_each(node_t, n, &node_tree) {
		for(int f = 0; f < 2; f++) {
			path_udp_t *u = &n->path_state.udp[f];

			if(!timerisset(&u->asked)) {
				continue;
			}

			/* Only the way that our data takes: doubt() takes the whole node off UDP */
			const int e = n->path_state.in_use - 1;
			const bool in_use = e >= 0 && entry_udp(e) && af_slot(entry_af(e)) == f;

			if(!in_use || !u->up || !timercmp(&u->heard, &u->asked, <) || ms_since(&u->asked) >= DOUBT_TIME * 1000
			                || !n->nexthop || n->nexthop == n) {
				timerclear(&u->asked);
				continue;
			}

			const connection_t *relay = n->nexthop->connection;

			if(ms_since(&u->asked) < DOUBT_AFTER) {
				probe(n, u, false);
				again = true;
				continue;
			}

			if(!relay || net_change_in_doubt(relay)) {
				again = true;
				continue;
			}

			doubt(n, u);
		}
	}

	if(again) {
		timeout_set(&doubt_timer, &(struct timeval) {
			0, DOUBT_EVERY * 1000
		});
	} else {
		timeout_del(&doubt_timer);
	}
}

void path_order_look(node_t *n) {
	if(n == myself || !path_engine_on(n) || n->status.udp_pinned) {
		return;
	}

	for(int f = 0; f < 2; f++) {
		path_udp_t *u = &n->path_state.udp[f];

		if(u->up) {
			u->moved = true;        /* it may be dead already, and we would know in PATH_DOWN s only */

			/* An address of the other one's home net: if one of us has left it, nothing we send there arrives.
			   Ask, and do not wait long for the answer: at home it takes a few milliseconds. */
			if(is_home_address(&u->addr) && n->nexthop && n->nexthop != n && udp_discovery && n->status.validkey) {
				u->asked = now;
				probe(n, u, false);

				if(!doubt_timer.cb) {
					timeout_add(&doubt_timer, doubt_handler, &doubt_timer, &(struct timeval) {
						0, DOUBT_EVERY * 1000
					});
				}
			}
		} else if(u->step.tv_sec) {
			u->stepping = false;
			u->next = now;
		}
	}
}

/* busy: a step of an earlier entry runs this tick; entries are tried one at a time, in order */
static void udp_tick(node_t *n, const path_order_t *o, int i, bool probing, bool *busy) {
	path_state_t *s = &n->path_state;
	int e = o->entry[i];
	path_udp_t *u = &s->udp[af_slot(entry_af(e))];
	const int use = place_in_use(s, o);
	const int last = use >= 0 ? use : o->count;

	if(i > last) {
		return;         /* later than the entry in use: not checked */
	}

	if(u->up && ms_since(&u->heard) > down_after() * 1000) {
		u->up = false;
		u->rtt = 0;
		u->step = now;          /* the re-check counts from here */
		u->next = later(PATH_RECHECK);

		if(i == use) {
			s->lost = now;
		}

		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: %s to %s is down: no answer for %ld.%03ld s; next try in %d s", path_entry_names[e], n->name, ms_since(&u->heard) / 1000, ms_since(&u->heard) % 1000, PATH_RECHECK);
		return;
	}

	if(!probing) {
		return;
	}

	if(u->up) {
		if(u->moved) {
			u->moved = false;
			take_guesses(n, u, entry_af(e), false);
			u->look = later(PATH_STEP);
		}

		const bool looking = timercmp(&now, &u->look, <);

		/* Without an answer ask again soon: on a way that loses a fifth, four in a row get lost twice an hour */
		if(ms_since(&u->sent) >= (looking || u->pinged ? 1000 : keepalive_every() * 1000)) {
			probe(n, u, looking);
		}

		return;
	}

	if(u->stepping) {
		*busy = true;

		if(ms_since(&u->step) >= PATH_STEP * 1000) {
			u->stepping = false;
			logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: %s to %s: no answer in a step of %ld.%03ld s; next try in %ld s", path_entry_names[e], n->name, ms_since(&u->step) / 1000, ms_since(&u->step) % 1000, (long)(u->next.tv_sec - now.tv_sec));
		} else if(ms_since(&u->sent) >= 1000) {
			probe(n, u, true);
		}

		return;
	}

	if(*busy || timercmp(&now, &u->next, <)) {
		return;
	}

	take_guesses(n, u, entry_af(e), true);

	if(!u->known && !u->guesses) {
		u->next = later(PATH_RECHECK);
		logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: %s to %s: no address of that family is known; next try in %d s", path_entry_names[e], n->name, PATH_RECHECK);
		return;
	}

	if(u->step.tv_sec) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: trying %s to %s for %d s (re-check, %ld.%03ld s after it went down or its last try)", path_entry_names[e], n->name, PATH_STEP, ms_since(&u->step) / 1000, ms_since(&u->step) % 1000);
	} else {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: trying %s to %s for %d s", path_entry_names[e], n->name, PATH_STEP);
	}

	u->pinged = false;      /* what it was asked before this step does not matter any more */
	u->stepping = true;
	u->step = now;
	u->next = later(PATH_RECHECK);
	*busy = true;
	probe(n, u, true);
}

static int first_tcp_family(const path_order_t *o) {
	for(int i = 0; i < o->count; i++) {
		if(!entry_udp(o->entry[i])) {
			return entry_af(o->entry[i]);
		}
	}

	return AF_UNSPEC;
}

static const char *family_word(int family) {
	return family == AF_INET ? "ipv4" : family == AF_INET6 ? "ipv6" : "?";
}

/* The digit of an entry's name: udp4, tcp6 */
static const char *family_digit(int family) {
	return family == AF_INET ? "4" : family == AF_INET6 ? "6" : "?";
}

#define PATH_RETIRE 10                  /* seconds the dialling end waits for the peer to close a replaced connection */

/* ack_h(): old was replaced by a connection we dialled; the peer closes it once it moved too */
void path_retire(node_t *n, connection_t *old) {
	n->path_state.retired = old;
	n->path_state.retired_at = now;
}

static void retire_tick(node_t *n) {
	path_state_t *s = &n->path_state;

	if(!s->retired) {
		return;
	}

	for list_each(connection_t, c, &connection_list) {
		if(c == s->retired) {
			if(ms_since(&s->retired_at) < PATH_RETIRE * 1000) {
				return;
			}

			logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: %s did not close the meta connection it replaced in %d s: closing it", n->name, PATH_RETIRE);
			s->retired = NULL;
			terminate_connection(c, false);
			return;
		}
	}

	s->retired = NULL;      /* the peer closed it */
}

static void tcp_tick(node_t *n, const path_order_t *o) {
	path_state_t *s = &n->path_state;
	connection_t *c = n->connection;
	int family = (c && c->edge) ? c->address.sa.sa_family : AF_UNSPEC;

	if(family == AF_UNSPEC) {
		return;
	}

	/* dial_pass is not reset here: a dial round tries each family once, and a connection
	   lost in the last family waits for the retry like tinc's own (path_dial_next() starts
	   the next round at the first family). Resetting it while connected made the loss of
	   a connection dial again at once, a dial still running when `tinc purge` came. */

	if(family != s->conn_family) {
		if(s->conn_family != AF_UNSPEC) {
			logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: the meta connection with %s is now in %s (was %s)", n->name, family_word(family), family_word(s->conn_family));
		}

		s->conn_family = family;
		s->tcp_next = later(PATH_RECHECK);
	}

	int want = first_tcp_family(o);

	/* G2 (v1.3): a working meta connection is replaced only while a tcp entry carries our
	   data: a move withdraws and re-adds an edge, which the whole mesh sees */
	if(!s->in_use || udp_in_use(s)) {
		return;
	}

	/* Only a connection we dialled, not through a proxy: the other side chooses the family of its own.
	   A connection to a neighbour is only for the home address where it answered. */
	if(want == AF_UNSPEC || want == family || !c->outgoing || c->outgoing->neighbour || proxytype || timercmp(&now, &s->tcp_next, <)) {
		return;
	}

	s->tcp_next = later(PATH_RECHECK);

	address_cache_t *cache = open_address_cache(n);
	const sockaddr_t *sa;

	while((sa = get_recent_address(cache)) && sa->sa.sa_family != want) {
	}

	if(sa) {
		char *hostname = sockaddr2hostname(sa);
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: re-checking tcp%s to %s: dialling %s (the meta connection is in %s)", family_digit(want), n->name, hostname, family_word(family));
		free(hostname);
		do_path_dial(n, sa);
	}

	close_address_cache(cache);
}

/* The list with the udp entry of this slot first of the two and the other one right behind it: so nothing
   between them takes our data while the one that goes first now is still being tried */
static void turn_list(path_state_t *s, const path_order_t *list, int slot) {
	s->turned.count = 0;

	for(int i = 0, udp = 0; i < list->count; i++) {
		if(!entry_udp(list->entry[i])) {
			s->turned.entry[s->turned.count++] = list->entry[i];
		} else if(!udp++) {
			s->turned.entry[s->turned.count++] = slot ? PATH_IPV6_UDP : PATH_IPV4_UDP;
			s->turned.entry[s->turned.count++] = slot ? PATH_IPV4_UDP : PATH_IPV6_UDP;
		}
	}
}

/* A udp entry in use that loses too much of our data: try the other one, and keep the better one */
static void loss_tick(node_t *n) {
	path_state_t *s = &n->path_state;
	loss_choice_t *c = &s->choice;
	const path_order_t *list = list_of(n);
	const int used = udp_in_use(s) ? af_slot(entry_af(s->in_use - 1)) : -1;
	int first = -1;

	for(int i = 0; i < list->count && first < 0; i++) {
		if(entry_udp(list->entry[i])) {
			first = af_slot(entry_af(list->entry[i]));
		}
	}

	/* A pin leaves no choice, also one that came in the middle of a trial */
	if(n->status.udp_pinned || !order_has(list, PATH_IPV4_UDP) || !order_has(list, PATH_IPV6_UDP)) {
		memset(c, 0, sizeof(*c));
		s->turned.count = 0;
		return;
	}

	const uint32_t left = c->left;
	const int rtt[2] = {s->udp[0].rtt, s->udp[1].rtt};
	const loss_step_t step = loss_choose(c, n->loss, first, used, rtt);

	if(step == LOSS_STAY) {
		return;
	}

	const int slot = c->prefer ? c->prefer - 1 : first;

	if(c->prefer || c->trial) {
		turn_list(s, list, slot);
	} else {
		s->turned.count = 0;
	}

	/* The same entry is in use, but others are behind it now */
	const path_order_t *o = order_of(n);
	const int use = place_in_use(s, o);

	if(use >= 0) {
		leave_later(s, o, use);
	}

	const char *now_first = slot ? "udp6" : "udp4";
	const char *other = slot ? "udp4" : "udp6";

	if(step == LOSS_TRY) {
		s->udp[slot].next = now;
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: %s to %s loses %"PRIu32".%"PRIu32" %% of our data: trying %s", other, n->name, c->left / 10, c->left % 10, now_first);
	} else if(step == LOSS_KEEP) {
		const uint32_t loses = loss_permille(&n->loss[slot].to_it);
		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: %s to %s loses %"PRIu32".%"PRIu32" %%, %s lost %"PRIu32".%"PRIu32" %%: staying on %s", now_first, n->name, loses / 10, loses % 10, other, left / 10, left % 10, now_first);
	} else {
		const loss_meter_t *m = &n->loss[!slot].to_it;
		const uint32_t loses = loss_permille(m);
		char result[64] = "did not answer, or there was too little data";

		if(m->at) {
			snprintf(result, sizeof(result), "loses %"PRIu32".%"PRIu32" %%", loses / 10, loses % 10);
		}

		logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: %s to %s %s, %s lost %"PRIu32".%"PRIu32" %%: back to %s; no other trial for %ld s", other, n->name, result, now_first, left / 10, left % 10, now_first, (long)MAX(0, c->hold - now.tv_sec));
	}
}

/* A reload that changed the list: what was learned is about another one. A udp entry that is not listed
   any more is not up either. */
static void check_list(node_t *n) {
	path_state_t *s = &n->path_state;
	const path_order_t *list = list_of(n);

	if(same_list(list, &s->listed)) {
		return;
	}

	s->listed = *list;
	s->turned.count = 0;
	memset(&s->choice, 0, sizeof(s->choice));

	for(int f = 0; f < 2; f++) {
		if(!order_has(list, f ? PATH_IPV6_UDP : PATH_IPV4_UDP)) {
			memset(&s->udp[f], 0, sizeof(s->udp[f]));
		}
	}
}

static void tick_node(node_t *n) {
	path_state_t *s = &n->path_state;

	if(!path_engine_on(n) || !engine_direct(n)) {
		if(s->in_use || s->udp[0].up || s->udp[1].up || s->udp[0].step.tv_sec || s->udp[1].step.tv_sec) {
			memset(s->udp, 0, sizeof(s->udp));
			s->in_use = 0;
			n->udp_ping_rtt = -1;
			s->lost.tv_sec = 0;
		}

		if(!n->connection) {
			s->conn_family = AF_UNSPEC;
		}

		return;
	}

	check_list(n);
	const path_order_t *o = order_of(n);

	/* tinc probes a node only while it has traffic for it (try_tx: our data, a relay, the
	   ping timer of a meta connection); so does the order. After an idle spell, an entry up
	   before it gets a step's time to answer again rather than being declared down. */
	bool idle = ms_since(&s->wanted) > PATH_IDLE * 1000;

	if(idle) {
		s->idle = true;
		select_use(n, o);
		return;
	}

	if(s->idle) {
		s->idle = false;

		for(int f = 0; f < 2; f++) {
			if(s->udp[f].up && ms_since(&s->udp[f].heard) > (down_after() - PATH_STEP) * 1000) {
				s->udp[f].heard = later(PATH_STEP - down_after());
			}
		}
	}

	bool probing = udp_discovery && n->status.validkey;
	bool busy = false;

	for(int i = 0; i < o->count; i++) {
		if(entry_udp(o->entry[i])) {
			udp_tick(n, o, i, probing, &busy);
		}
	}

	tcp_tick(n, o);
	select_use(n, o);
	loss_tick(n);
}

static void engine_tick_all(void) {
	for splay_each(node_t, n, &node_tree) {
		retire_tick(n);
		tick_node(n);
	}
}

static void engine_tick(void *data) {
	(void)data;

	engine_tick_all();
	relay_choice_tick();

	timeout_set(&engine_timer, &(struct timeval) {
		1, 0
	});
}

static void engine_start(void) {
	if(!engine_timer.cb) {
		timeout_add(&engine_timer, engine_tick, NULL, &(struct timeval) {
			1, 0
		});
	}
}

static int rtt_since(const struct timeval *sent) {
	struct timeval rtt;
	gettimeofday(&now, NULL);
	timersub(&now, sent, &rtt);
	return rtt.tv_sec < 0 ? 0 : MAX(1, (int)(rtt.tv_sec * 1000000 + rtt.tv_usec));
}

/* It looks for a better address, and the one in use still answers: it did since the look began,
   and at one of the last probes, which go out every second meanwhile */
static bool look_holds(const path_udp_t *u) {
	return u->up && timercmp(&now, &u->look, <) && ms_since(&u->heard) <= ms_since(&u->look) + PATH_STEP * 1000
	       && ms_since(&u->heard) < 3000;
}

/* A probe answer from n arrived at us from sa; to_probe: to one of the order's own probes,
   not to an MTU probe */
void path_udp_heard(node_t *n, const sockaddr_t *sa, bool to_probe) {
	int slot = af_slot(sa->sa.sa_family);

	if(!path_engine_on(n) || slot < 0 || !path_udp_allowed(n, sa->sa.sa_family)) {
		return;
	}

	const path_order_t *o = order_of(n);
	const int use = place_in_use(&n->path_state, o);
	path_udp_t *u = &n->path_state.udp[slot];

	const bool other = u->known && sockaddrcmp(&u->addr, sa);
	const bool guessed = other && u->guess_pinged;

	/* Only a quicker address is a better one */
	if(other && look_holds(u) && !(to_probe && guessed && (!u->rtt || rtt_since(&u->guess_sent) < u->rtt))) {
		u->guess_pinged = u->guess_pinged && !to_probe;
		return;
	}

	u->addr = *sa;
	u->known = true;

	/* An answer on an entry later than the one in use (an old peer answers by the address it
	   last heard us from): kept as that family's address, but the entry is not checked */
	for(int i = 0; use >= 0 && i < o->count; i++) {
		if(o->entry[i] == (slot ? PATH_IPV6_UDP : PATH_IPV4_UDP) && i > use) {
			return;
		}
	}

	u->heard = now;

	if(to_probe && (guessed || u->pinged)) {
		if(guessed || !u->repeated) {
			u->rtt = rtt_since(guessed ? &u->guess_sent : &u->sent);
		}

		*(guessed ? &u->guess_pinged : &u->pinged) = false;
		update_rtt(n);
	}

	if(!u->up) {
		u->up = true;
		u->moved = false;
		u->look = later(PATH_STEP);     /* the first address that answers need not be the best one */

		if(u->stepping) {
			logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: udp%s to %s is up (answered %ld.%03ld s into its step)", family_digit(sa->sa.sa_family), n->name, ms_since(&u->step) / 1000, ms_since(&u->step) % 1000);
		} else {
			logger(DEBUG_ALWAYS, LOG_NOTICE, "PathOrder: udp%s to %s is up (it answered by that family)", family_digit(sa->sa.sa_family), n->name);
		}

		u->stepping = false;

		if(engine_direct(n)) {
			select_use(n, order_of(n));
		}
	}
}

/* A genuine packet came straight from n, from sa, by this listening socket. Never call it for a
   packet that is not verified yet or was relayed: it decides which port our packets leave from. */
void path_udp_came(node_t *n, const sockaddr_t *sa, size_t sock) {
	int slot = af_slot(sa->sa.sa_family);

	if(slot >= 0 && path_engine_on(n)) {
		n->path_state.udp[slot].came_from = *sa;
		n->path_state.udp[slot].came_by = sock;
	}
}

/* The listening socket for our packets to n at sa: the one its packets from there reach, else the
   first one of that family */
size_t path_udp_sock(const node_t *n, const sockaddr_t *sa) {
	int slot = af_slot(sa->sa.sa_family);

	if(slot >= 0 && path_engine_on(n)) {
		const path_udp_t *u = &n->path_state.udp[slot];

		if(u->came_from.sa.sa_family == sa->sa.sa_family && !sockaddrcmp(&u->came_from, sa)
		                && u->came_by < (size_t)listen_sockets && listen_socket[u->came_by].sa.sa.sa_family == sa->sa.sa_family) {
			return u->came_by;
		}
	}

	for(int i = 0; i < listen_sockets; i++) {
		if(listen_socket[i].sa.sa.sa_family == sa->sa.sa_family) {
			return i;
		}
	}

	return 0;
}

/* n became unreachable: what it told us before says nothing about its next address */
void path_udp_forget(node_t *n) {
	for(int f = 0; f < 2; f++) {
		memset(&n->path_state.udp[f].came_from, 0, sizeof(n->path_state.udp[f].came_from));
		n->path_state.udp[f].came_by = 0;
	}
}

/* A packet from n came from sa, not n->address: may tinc move n->address there? Only within
   the family in use (a NAT that changed our peer's port); another family's address is kept
   for that family's next step. */
bool path_udp_moves(node_t *n, const sockaddr_t *sa) {
	if(!path_engine_on(n) || n->status.udp_pinned) {
		return true;    /* tinc's own rules (a pin maps every address to itself) */
	}

	const path_state_t *s = &n->path_state;
	int slot = af_slot(sa->sa.sa_family);

	if(slot < 0) {
		return false;
	}

	path_udp_t *u = &n->path_state.udp[slot];

	if(udp_in_use(s) && entry_af(s->in_use - 1) == sa->sa.sa_family) {
		if(look_holds(u)) {
			return false;   /* n still sends the old way: it looks, too */
		}

		u->addr = *sa;
		return true;
	}

	if(!u->up) {
		u->addr = *sa;
		u->known = true;
	}

	return false;
}

/* n answers at sa, by the family in use or by another one */
bool path_udp_up_at(const node_t *n, const sockaddr_t *sa) {
	int slot = af_slot(sa->sa.sa_family);

	if(!path_engine_on(n) || slot < 0) {
		return false;
	}

	const path_udp_t *u = &n->path_state.udp[slot];
	return u->up && !sockaddrcmp(&u->addr, sa);
}

/* The dial order: the families of the tcp entries, then those of the others */
static int dial_order(const path_order_t *o, int families[2]) {
	int count = 0;

	for(int pass = 0; pass < 2; pass++) {
		for(int i = 0; i < o->count; i++) {
			int af = entry_af(o->entry[i]);

			if(entry_udp(o->entry[i]) == (pass == 1) && (count == 0 || families[0] != af) && count < 2) {
				families[count++] = af;
			}
		}
	}

	return count;
}

int path_dial_family(const node_t *n) {
	const path_order_t *o = list_of(n);
	int families[2];

	if(!o) {
		return AF_UNSPEC;
	}

	int count = dial_order(o, families);
	return n->path_state.dial_pass < count ? families[n->path_state.dial_pass] : AF_UNSPEC;
}

/* The place of this family in the dial order, from 0 */
int path_dial_rank(const node_t *n, int family) {
	const path_order_t *o = list_of(n);
	int families[2];
	int count = o ? dial_order(o, families) : 0;

	for(int i = 0; i < count; i++) {
		if(families[i] == family) {
			return i;
		}
	}

	return count;
}

/* Every address of this pass's family failed: true if there is a next family to dial */
bool path_dial_next(node_t *n) {
	const path_order_t *o = list_of(n);
	int families[2];

	if(!o) {
		return false;
	}

	int count = dial_order(o, families);

	if(n->path_state.dial_pass + 1 < count) {
		n->path_state.dial_pass++;
		logger(DEBUG_CONNECTIONS, LOG_INFO, "PathOrder: no %s address of %s answered, dialling %s next", family_word(families[n->path_state.dial_pass - 1]), n->name, family_word(families[n->path_state.dial_pass]));
		return true;
	}

	n->path_state.dial_pass = 0;
	return false;
}


/* One SPTPS record from `from` to `to`: relay is its UDP hop, to->nexthop its TCP hop.
   udp_possible: tinc could send it by UDP at all (a direct packet or a relay that relays);
   tcponly: TCPOnly on either end; wish_tcp: DataOverTCP or DirectPath asks for TCP.
   Relayed packets and probes are never dropped: without a udp entry they go inside the
   meta connection, which is always allowed. Our own data obeys the list, and is dropped
   (counted, logged once a minute) when no allowed path is up. */
path_send_t path_order_route(node_t *to, const node_t *from, const node_t *relay,
                             bool probe, size_t len, bool udp_possible, bool tcponly, bool wish_tcp) {
	if(!order_of(relay) && !order_of(to->nexthop)) {
		return PATH_SEND_AS_IS;
	}

	bool udp_listed = path_udp_any(relay);

	/* Stage 2: our data to a node we reach directly goes on the first entry that is up;
	   on a udp entry, tinc's own rules (n->address and its MTU follow that entry) */
	if(from == myself && !probe && relay == to && path_engine_on(to) && engine_direct(to)
	                && to->path_state.in_use && !entry_udp(to->path_state.in_use - 1)) {
		return PATH_SEND_TCP;
	}

	if(from != myself || probe) {
		return udp_listed ? PATH_SEND_AS_IS : PATH_SEND_TCP;
	}

	bool want_tcp = tcponly || wish_tcp || !udp_possible || !udp_listed || len > relay->minmtu;

	if(!want_tcp) {
		return PATH_SEND_AS_IS;
	}

	if(path_tcp_data_allowed(to->nexthop)) {
		return PATH_SEND_TCP;
	}

	if(udp_listed && udp_possible && !tcponly && relay->status.udp_confirmed && len <= relay->mtu) {
		return PATH_SEND_UDP;
	}

	to->path_drops++;

	if(now.tv_sec - to->path_drop_log >= PATH_DROP_LOG_INTERVAL) {
		to->path_drop_log = now.tv_sec;
		logger(DEBUG_ALWAYS, LOG_WARNING, "PathOrder: no allowed path for our data to %s is up (UDP %s, TCP not listed): %u packets dropped so far", to->name, udp_listed ? "not confirmed" : "not listed", to->path_drops);
	}

	return PATH_SEND_DROP;
}

static const char *family_name(int family) {
	return family == AF_INET ? "4" : family == AF_INET6 ? "6" : NULL;
}

/* For "tinc dump nodes": the list in effect, "<source>:<entries>[!<why ignored>]", and the
   path our own data takes now: "udp4" … "tcp6", "relay:<node>", "none", or
   "-" for this node. Without PathOrder the list is what AddressFamily and DirectPath amount
   to (shown only). Both are single words: the control protocol splits on spaces. */
void path_order_status(const node_t *n, char *list, size_t listlen, char *inuse, size_t inuselen) {
	const path_order_t *o = list_of(n);
	const char *source = !o ? "legacy" : n->path_source == PATH_SOURCE_HOST ? "host" : o == &default_order ? "default" : "node";
	path_order_t shown = {0};

	if(o) {
		shown = *o;
	} else {
		/* AddressFamily: IPv4 first (no order was chosen); DirectPath: the protocol order */
		unsigned fam = node_families();
		uint8_t dp = n == myself ? DIRECT_PATH_UDP : n->direct_path;
		bool tcp_first = dp == DIRECT_PATH_TCP_UDP || dp == DIRECT_PATH_TCP;
		bool with_udp = dp != DIRECT_PATH_TCP;

		for(int pass = 0; pass < 2; pass++) {
			bool udp = (pass == 0) != tcp_first;

			if(udp && !with_udp) {
				continue;
			}

			if(fam & FAM4) {
				shown.entry[shown.count++] = udp ? PATH_IPV4_UDP : PATH_IPV4_TCP;
			}

			if(fam & FAM6) {
				shown.entry[shown.count++] = udp ? PATH_IPV6_UDP : PATH_IPV6_TCP;
			}
		}
	}

	char entries[64];
	path_order_list(&shown, entries, sizeof(entries));
	snprintf(list, listlen, "%s:%s%s%s", source, entries, n->path_ignored ? "!" : "", path_ignored_names[n->path_ignored]);

	if(n == myself) {
		snprintf(inuse, inuselen, "-");
		return;
	}

	if(!n->status.reachable) {
		snprintf(inuse, inuselen, "none");
		return;
	}

	node_t *relay = n->relay_choice.over ? n->relay_choice.over : (n->via != myself) ? n->via : n->nexthop;

	if(relay != n) {
		snprintf(inuse, inuselen, "relay:%s", relay->name);
		return;
	}

	if(path_engine_on(n) && engine_direct(n) && n->path_state.in_use) {
		snprintf(inuse, inuselen, "%s", path_entry_names[n->path_state.in_use - 1]);
		return;
	}

	bool wish_tcp = (n->data_over_tcp && n->connection && n->nexthop == n) || direct_path_data_over_tcp(n)
	                || ((myself->options | n->options) & OPTION_TCPONLY);
	const char *udpfam = family_name(n->address.sa.sa_family);

	if(n->status.udp_confirmed && udpfam && path_udp_allowed(n, n->address.sa.sa_family) && (!wish_tcp || !path_tcp_data_allowed(n))) {
		snprintf(inuse, inuselen, "udp%s", udpfam);
	} else if(n->nexthop == n && n->connection && path_tcp_data_allowed(n)) {
		const char *tcpfam = family_name(n->connection->address.sa.sa_family);
		snprintf(inuse, inuselen, tcpfam ? "tcp%s" : "%s", tcpfam ? tcpfam : "proxy");
	} else if(n->nexthop != n) {
		snprintf(inuse, inuselen, "relay:%s", n->nexthop->name);
	} else {
		snprintf(inuse, inuselen, "none");
	}
}

/* For "tinc dump nodes": the round trip time of the path our data takes (inuse, as written by
   path_order_status()), in microseconds. -1: not known. On TCP that is the time of a PING on
   the meta connection, so it includes what waits in the queues before it, as for our data.
   Through a relay it is -1: no probe of ours goes all the way to n and back. */
int path_order_rtt(const node_t *n, const char *inuse) {
	if(!strncmp(inuse, "udp", 3)) {
		return n->udp_ping_rtt;
	}

	if((!strncmp(inuse, "tcp", 3) || !strcmp(inuse, "proxy")) && n->connection && n->connection->ping_rtt) {
		return n->connection->ping_rtt;
	}

	return -1;
}
