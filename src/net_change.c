/*
    net_change.c -- notice a change of network at once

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
    A meta connection that died with the network it was made on looks alive until a PING gets no answer: up to
    PingInterval + PingTimeout seconds. Asking earlier does not help alone, as the PING waits in the same dead TCP
    connection. So after a change we ask, and dial a second connection beside the first one at the same moment:

    - The PONG comes first: the old connection is fine, the new dial is dropped. A PONG takes one round trip and a
      login three, so that is what happens if nothing was wrong.
    - The login is done first: the new connection takes the place of the old one in one step (ack_h()), so the
      nodes stay reachable and keep their keys.

    The peer moves to the new connection as soon as our ACK arrives. So once we sent that the new connection is never
    dropped, whatever the old one says: else both ends could be left without any.

    Only the end that dialled the standing connection dials beside it. If both did, each could keep the other one's.
    The exception: our address is gone, so the peer does not hear of the change. Then we dial, too, if we have a
    ConnectTo, but first we give a dial of the peer the time to be done.
*/

#include "system.h"

#include "address_cache.h"
#include "connection.h"
#include "device.h"
#include "event.h"
#include "list.h"
#include "logger.h"
#include "net.h"
#include "net_change.h"
#include "netutl.h"
#include "node.h"
#include "path_order.h"
#include "protocol.h"
#include "utils.h"
#include "xalloc.h"

#ifdef HAVE_WINDOWS
#define ADDRESS_GONE WSAEADDRNOTAVAIL
#else
#define ADDRESS_GONE EADDRNOTAVAIL
#endif

#define ROUND_INTERVAL 2        /* seconds between two rounds of asking */
#define CHANGE_TIME 10          /* seconds after a change in which a failed dial is tried again every second */
#define PEER_FIRST 2            /* seconds in which the peer that dialled can replace its connection before we do */
#define SILENT_TIME 2           /* seconds without an ACK for what we sent after which we dial beside the connection */
#define SILENT_AGAIN 5          /* seconds between two such dials after the first CHANGE_TIME seconds */
#define PROBE_TIME 3            /* seconds in which we repeat a UDP probe that got no answer */
#define FORGET_TIME (PROBE_TIME + 1)    /* the size of a packet is forgotten so many seconds after a change at the latest */

static timeout_t round_timer;
static struct timeval changed_at;
static time_t last_round;
static time_t recent_until;
static time_t probe_until;
static time_t forget_until;

/* Which changes matter */

bool way_changed(way_t *known, const way_t *w) {
	if(!w->known) {
		known->lost = true;
		return false;
	}

	const bool changed = known->lost || (known->known && (known->index != w->index || memcmp(known->from, w->from, sizeof(known->from))));
	*known = *w;
	known->lost = false;
	return changed;
}

typedef struct carrier_t {
	unsigned int index;
	bool up;
	bool back;      /* since the last look */
} carrier_t;

static carrier_t *carriers;
static int carrier_count;

static carrier_t *find_carrier(unsigned int index) {
	for(int i = 0; i < carrier_count; i++) {
		if(carriers[i].index == index) {
			return &carriers[i];
		}
	}

	return NULL;
}

bool carrier_back(unsigned int index, bool up) {
	carrier_t *carrier = find_carrier(index);

	if(!carrier) {
		carriers = xrealloc(carriers, (carrier_count + 1) * sizeof(*carriers));
		carrier = &carriers[carrier_count++];
		*carrier = (carrier_t) {
			.index = index, .up = up
		};
		return false;
	}

	const bool back = up && !carrier->up;
	carrier->up = up;
	carrier->back |= back;
	return back;
}

/* Is this a live connection with a neighbour? */
static bool standing(const connection_t *c) {
	return c->edge && c->node && c->node->connection == c && !c->status.control;
}

/* The dial beside the connection that this outgoing has, if there is one under way */
static connection_t *dial_under_way(const outgoing_t *outgoing) {
	for list_each(connection_t, c, &connection_list) {
		if(c->outgoing == outgoing && !c->node && !c->edge) {
			return c;
		}
	}

	return NULL;
}

/* Is the address that this connection has at our end no longer one of this machine? */
static bool own_address_gone(const connection_t *c) {
	sockaddr_t sa;
	socklen_t len = sizeof(sa);

	if(getsockname(c->socket, &sa.sa, &len) || (sa.sa.sa_family != AF_INET && sa.sa.sa_family != AF_INET6)) {
		return false;
	}

	int fd = socket(sa.sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

	if(fd == -1) {
		return false;
	}

	sockaddr_setport(&sa, "0");
	const bool gone = bind(fd, &sa.sa, SALEN(sa.sa)) && sockerrno == ADDRESS_GONE;
	closesocket(fd);
	return gone;
}

/* Dial beside the connection c: first where it goes to, then the other addresses we know, one at each call */
static void dial_beside(connection_t *c) {
	/* If the peer dialled, it did so from any port. In the edge is the one it listens on. */
	const sockaddr_t *there = c->status.dialled ? &c->address : &c->edge->address;
	outgoing_t *outgoing = c->outgoing;
	node_t *n = c->node;
	connection_t *dial = NULL;

	for(int pass = 0; pass < 2 && !dial; pass++) {
		if(!outgoing->beside_tried) {
			outgoing->beside_tried = 1;
			dial = do_path_dial(n, there);
			pass = 1;
		}

		address_cache_t *cache = open_address_cache(n);
		const sockaddr_t *sa;
		int i = 0;

		while(!dial && (sa = get_recent_address(cache))) {
			if(!path_meta_allowed(n, sa->sa.sa_family) || !sockaddrcmp(sa, there) || ++i < outgoing->beside_tried) {
				continue;
			}

			outgoing->beside_tried = i + 1;
			dial = do_path_dial(n, sa);
		}

		close_address_cache(cache);

		if(!dial) {
			outgoing->beside_tried = 0;     /* from the start again: now, or in a second */
		}
	}

	if(dial) {
		dial->beside = true;
	}
}

/* A connection to a neighbour is only for this home: elsewhere a stranger can be at that address */
static bool may_dial_beside(const connection_t *c) {
	return c->outgoing && !c->outgoing->neighbour && c->status.dialled && !proxytype;
}

/* The peer dialled c, and our address is gone: is it our turn to dial? */
static bool our_turn(const connection_t *c) {
	if(!c->outgoing || c->outgoing->neighbour || c->status.dialled || proxytype || !c->gone_since || now.tv_sec - c->gone_since < PEER_FIRST) {
		return false;
	}

	for list_each(connection_t, other, &connection_list) {
		if(other != c && !other->node && !other->status.control && other->name && !strcmp(other->name, c->name)) {
			return false;   /* the peer is here already */
		}
	}

	return true;
}

/* Does this connection still have to show that it lives? */
static bool in_doubt(const connection_t *c) {
	return c->check_ping || c->gone_since;
}

bool net_change_in_doubt(const connection_t *c) {
	return in_doubt(c);
}

static void ask(connection_t *c) {
	c->ask_it = false;

	if(own_address_gone(c)) {
		if(!c->gone_since) {
			c->gone_since = now.tv_sec;
		}
	} else {
		c->gone_since = 0;

		/* The peer dialled it, so the peer dials beside it. We only wait: after a longer silence TCP itself
		   repeats what it sent so late that a PONG could not be here in time, and we would close a
		   connection that comes back by itself. */
		if(!c->status.dialled) {
			return;
		}

		/* If a PING is out already it keeps its time: asking again and again must not keep a dead
		   connection alive */
		if(!(c->status.pinged ? send_rtt_ping(c) : send_ping(c))) {
			return;
		}

		c->check_ping = c->pings_sent;
		c->check_sent = now.tv_sec;
	}
}

static void probe_udp(node_t *n) {
	timerclear(&n->udp_ping_sent);
	try_tx(n, false);
}

/* Does the new line take packets of the size we had? The answer comes before a new connection is ready, and then the size
   need not be forgotten: else an upload at full speed would go by that connection for a moment, and what does not fit in
   there is lost. */
static void ask_size(node_t *n) {
	const length_t mtu = node_mtu_to_ask(n);

	if(mtu) {
		ask_moved_peer(n, NULL, mtu);
	}
}

#ifndef RENEW_UDP_SOCKETS       /* new sockets do the same */

/* A dead connection no longer takes a node off the map for a moment, as the new one is ready before that. But with the node
   went the size of a packet to it, and the new line may swallow what the old one took. The size is only checked when
   something is sent, and an upload that hangs sends next to nothing: it would stand still for minutes.

   From then on big packets go by TCP. Not before TCP can take them: right after a change there often is only the old
   connection, and what it gets on another Wi-Fi is lost, while the new line may well take the old size by UDP. So we wait
   until the connection that they would go by has answered, or another one has taken its place. If nothing of that
   happens, a line that swallows them must not be asked in vain for long: then the search for the size begins.
   If UDP is given up meanwhile, or the size is reset for another reason, there is nothing left to forget. Nor if a
   question of that size is answered on the new line before (keep_node_mtu()).
   A connection that the peer dialled is not asked, so it is never in doubt: then the size is forgotten at once, and an
   answer to that question brings it back. */
static bool tcp_in_doubt(const node_t *n) {
	const node_t *hop = n->nexthop && n->nexthop->connection ? n->nexthop : n;
	return n->status.reachable && hop->connection && in_doubt(hop->connection);
}

static void forget_sizes_due(void) {
	const bool late = now.tv_sec >= forget_until || forget_until - now.tv_sec > FORGET_TIME;
	int count = 0;

	for splay_each(node_t, n, &node_tree) {
		if(n->mtu_forget_due && (late || !tcp_in_doubt(n))) {
			forget_node_mtu(n);
			count++;
		}
	}

	if(count) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Network change: looking for the packet sizes again (%d nodes)", count);
	}
}

static void forget_sizes(void) {
	forget_until = now.tv_sec + FORGET_TIME;

	for splay_each(node_t, n, &node_tree) {
		if(n != myself) {
			forget_node_mtu_soon(n);
		}
	}

	forget_sizes_due();
}

#else

static void forget_sizes_due(void) {
}

#endif

/* The neighbours learn our new UDP address from a probe. If none is answered soon, go on without UDP. */
static void probe_all(void) {
	for splay_each(node_t, n, &node_tree) {
		if(n == myself || !n->status.reachable || !n->status.udp_confirmed || !n->udp_ping_timeout.cb) {
			continue;
		}

		probe_udp(n);
		ask_size(n);
		ask_size(n);    /* one can get lost */
		timeout_set(&n->udp_ping_timeout, &(struct timeval) {
			PROBE_TIME + 1, 0
		});
	}

	probe_until = now.tv_sec + PROBE_TIME;
}

static void do_round(void) {
	int asked = 0, dialled = 0;

	last_round = now.tv_sec;
	recent_until = now.tv_sec + CHANGE_TIME;

	/* Dials beside a connection that were made before this change */
	for list_each(connection_t, c, &connection_list) {
		const connection_t *old = c->beside && !c->node && !c->ack_sent && c->outgoing ? c->outgoing->node->connection : NULL;

		if(old && old->ask_it && (own_address_gone(c) || (c->status.connecting && c->last_ping_time < now.tv_sec))) {
			terminate_connection(c, false);
		}
	}

	for list_each(connection_t, c, &connection_list) {
		if(!standing(c) || !c->ask_it) {
			continue;
		}

		ask(c);

		if(!in_doubt(c)) {
			continue;
		}

		asked++;

		if(!may_dial_beside(c)) {
			continue;
		}

		if(!dial_under_way(c->outgoing)) {
			c->outgoing->beside_tried = 0;
			dial_beside(c);
			dialled++;
		}
	}

	if(asked) {
		logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Network change: asked %d neighbours if they are still there, dialled %d of them again", asked, dialled);
	}

#ifndef RENEW_UDP_SOCKETS
	forget_sizes();
#endif

	probe_all();

	for splay_each(node_t, n, &node_tree) {
		path_order_look(n);
	}
}

static void round_handler(void *data) {
	(void)data;
	timeout_del(&round_timer);
	do_round();
}

static void want_round(void) {
	if(round_timer.cb) {
		return;
	}

	time_t wait = last_round + ROUND_INTERVAL - now.tv_sec;

	if(!last_round || wait <= 0 || wait > ROUND_INTERVAL) {
		do_round();
		return;
	}

	timeout_add(&round_timer, round_handler, &round_timer, &(struct timeval) {
		wait, 0
	});
}

void network_changed(void) {
	gettimeofday(&changed_at, NULL);

	for list_each(connection_t, c, &connection_list) {
		c->ask_it = standing(c);
	}

	want_round();
}

bool net_change_recent(void) {
	return now.tv_sec < recent_until && recent_until - now.tv_sec <= CHANGE_TIME;
}

bool net_change_pong(connection_t *c) {
	c->pongs_got++;

	if(!c->check_ping) {
		return true;
	}

	if((int32_t)(c->pongs_got - c->check_ping) < 0) {
		/* The answer to an earlier PING, maybe from before the change. The time to wait counts from ours. */
		c->last_ping_time = c->check_sent;
		return false;
	}

	c->check_ping = 0;
	forget_sizes_due();

	if(!c->outgoing || c->gone_since) {
		return true;
	}

	for list_each(connection_t, other, &connection_list) {
		if(other != c && other->beside && other->outgoing == c->outgoing && !other->node && !other->ack_sent) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "%s (%s) is still there, no need for another connection", c->name, c->hostname);
			terminate_connection(other, false);
		}
	}

	return true;
}

#ifdef HAVE_LINUX

/* For how many milliseconds has the peer's TCP not acknowledged anything, though we sent something? */
static long silent_for(connection_t *c, bool *slow) {
	struct tcp_info info = {0};
	socklen_t len = sizeof(info);

	if(getsockopt(c->socket, IPPROTO_TCP, TCP_INFO, &info, &len) || !info.tcpi_unacked) {
		timerclear(&c->silent_since);
		return 0;
	}

	struct timeval passed;
	timersub(&now, &c->silent_since, &passed);
	const long silent = passed.tv_sec * 1000 + passed.tv_usec / 1000;

	/* After a quiet spell the last ACK is old, too: count from when we first saw something unacknowledged */
	if(!timerisset(&c->silent_since) || silent < 0) {
		c->silent_since = now;
		return 0;
	}

	/* There was one since then. Something was under way then and is now, so count from it. */
	if((long)info.tcpi_last_ack_recv < silent) {
		const struct timeval ago = {info.tcpi_last_ack_recv / 1000, info.tcpi_last_ack_recv % 1000 * 1000};
		timersub(&now, &ago, &c->silent_since);
		return 0;
	}

	/* On a slow line an ACK takes its time */
	*slow = silent <= 3 * (long)(info.tcpi_rtt / 1000);
	return silent;
}

/* The peer may be on another network now, and only we can dial. Do so beside the connection we have. We do not
   ask with a PING: on a bad line we would close a connection that comes back by itself. */
static void look_for_silent(connection_t *c) {
	if(!may_dial_beside(c) || in_doubt(c)) {
		return;
	}

	bool slow = false;
	const long silent = silent_for(c, &slow);
	connection_t *dial = dial_under_way(c->outgoing);

	if(!silent) {
		if(c->silent && dial && dial->beside && !dial->ack_sent) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "%s (%s) answers again, no need for another connection", c->name, c->hostname);
			dial->needless = true;
		}

		c->silent = false;
		return;
	}

	/* Every second at first, then more seldom */
	if(silent < SILENT_TIME * 1000 || slow || dial || (silent > CHANGE_TIME * 1000 && silent / 1000 % SILENT_AGAIN)) {
		return;
	}

	if(!c->silent) {
		logger(DEBUG_CONNECTIONS, LOG_NOTICE, "%s (%s) has not acknowledged anything for %ld.%03ld s, dialling it beside this connection", c->name, c->hostname, silent / 1000, silent % 1000);
		c->silent = true;
		c->outgoing->beside_tried = 1;  /* the address that is silent comes last */
	}

	dial_beside(c);
}

#endif

void net_change_tick(void) {
#ifdef HAVE_LINUX

	for list_each(connection_t, c, &connection_list) {
		if(c->needless && !c->node && !c->ack_sent) {
			terminate_connection(c, false);
		}
	}

#endif
	/* A connection that is closed here can dial again, and that one is added at the end: it is not for us */
	int left = connection_list.count;

	for list_each(connection_t, c, &connection_list) {
		if(left-- <= 0) {
			break;
		}

		if(!standing(c)) {
			continue;
		}

#ifdef HAVE_LINUX
		look_for_silent(c);
#endif

		if(!in_doubt(c)) {
			continue;
		}

		if(c->gone_since) {
			if(!own_address_gone(c)) {
				ask(c);
			} else if(c->outgoing && now.tv_sec - c->gone_since >= pingtimeout) {
				/* Without an outgoing we could not dial again: the traffic by UDP would only end sooner */
				logger(DEBUG_CONNECTIONS, LOG_INFO, "The address of our end of the connection with %s (%s) is gone", c->name, c->hostname);
				terminate_connection(c, true);
				continue;
			}
		}

		if(net_change_recent() && (may_dial_beside(c) || our_turn(c)) && !dial_under_way(c->outgoing)) {
			dial_beside(c);
		}
	}

	forget_sizes_due();

	if(now.tv_sec <= probe_until && probe_until - now.tv_sec <= PROBE_TIME) {
		for splay_each(node_t, n, &node_tree) {
			if(n != myself && n->status.reachable && n->status.udp_confirmed && n->udp_ping_timeout.cb) {
				if(n->status.ping_sent) {
					probe_udp(n);
				}

				ask_size(n);
			}
		}
	}
}

/* The signal */

#ifdef HAVE_LINUX

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000
#endif

static const struct timeval GATHER = {0, 300000};       /* changes come in groups */

static int signal_fd = -1;
static int ask_fd = -1;
static io_t signal_io;
static timeout_t look_timer;

static unsigned int own_index(void) {
	return iface ? if_nametoindex(iface) : 0;
}

static void add_attribute(struct nlmsghdr *h, unsigned short type, const void *data, size_t len) {
	struct rtattr *a = (struct rtattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
	a->rta_type = type;
	a->rta_len = (unsigned short)RTA_LENGTH(len);
	memcpy(RTA_DATA(a), data, len);
	h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

/* Ask the kernel for the way to sa. False if it cannot be said; way->known is false if there is none. */
static bool get_way(const sockaddr_t *sa, way_t *way) {
	static uint32_t seq;
	const bool v6 = sa->sa.sa_family == AF_INET6;

	memset(way, 0, sizeof(*way));

	if(ask_fd == -1 || (!v6 && sa->sa.sa_family != AF_INET)) {
		return false;
	}

	struct {
		struct nlmsghdr h;
		struct rtmsg r;
		char attributes[128];
	} q;

	memset(&q, 0, sizeof(q));
	q.h.nlmsg_len = NLMSG_LENGTH(sizeof(q.r));
	q.h.nlmsg_type = RTM_GETROUTE;
	q.h.nlmsg_flags = NLM_F_REQUEST;
	q.h.nlmsg_seq = ++seq;
	q.r.rtm_family = v6 ? AF_INET6 : AF_INET;
	q.r.rtm_dst_len = v6 ? 128 : 32;

	if(v6) {
		add_attribute(&q.h, RTA_DST, &sa->in6.sin6_addr, 16);

		if(sa->in6.sin6_scope_id) {
			uint32_t scope = sa->in6.sin6_scope_id;
			add_attribute(&q.h, RTA_OIF, &scope, sizeof(scope));
		}
	} else {
		add_attribute(&q.h, RTA_DST, &sa->in.sin_addr, 4);
	}

	if(fwmark) {
		uint32_t mark = (uint32_t)fwmark;
		add_attribute(&q.h, RTA_MARK, &mark, sizeof(mark));
	}

	if(send(ask_fd, &q, q.h.nlmsg_len, 0) < 0) {
		return false;
	}

	/* The kernel answers during the send() */
	union {
		struct nlmsghdr h;
		char bytes[4096];
	} answer;
	ssize_t len;

	do {
		len = recv(ask_fd, &answer, sizeof(answer), MSG_DONTWAIT);

		if(len < (ssize_t)sizeof(answer.h)) {
			return false;
		}
	} while(answer.h.nlmsg_seq != seq);

	if(!NLMSG_OK(&answer.h, (size_t)len)) {
		return false;
	}

	if(answer.h.nlmsg_type != RTM_NEWROUTE) {
		return answer.h.nlmsg_type == NLMSG_ERROR;      /* no way */
	}

	const struct rtmsg *r = NLMSG_DATA(&answer.h);
	int left = (int)RTM_PAYLOAD(&answer.h);

	if(r->rtm_type != RTN_UNICAST && r->rtm_type != RTN_LOCAL) {
		return true;
	}

	for(const struct rtattr *a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
		if(a->rta_type == RTA_OIF && RTA_PAYLOAD(a) >= sizeof(way->index)) {
			memcpy(&way->index, RTA_DATA(a), sizeof(way->index));
		} else if(a->rta_type == RTA_PREFSRC) {
			memcpy(way->from, RTA_DATA(a), MIN(RTA_PAYLOAD(a), sizeof(way->from)));
		}
	}

	/* Into our own VPN: that says nothing about the network */
	if(way->index == own_index()) {
		return false;
	}

	way->known = true;
	return true;
}

/* The other end of the socket: a proxy, if there is one */
static bool get_connection_way(const connection_t *c, way_t *way) {
	sockaddr_t sa;
	socklen_t len = sizeof(sa);
	return !getpeername(c->socket, &sa.sa, &len) && get_way(&sa, way);
}

static bool get_outgoing_way(const outgoing_t *outgoing, way_t *way) {
	return outgoing->tried.count && get_way(&outgoing->tried.address[outgoing->tried.count - 1], way);
}

static bool is_back(const way_t *way) {
	const carrier_t *carrier = way->known ? find_carrier(way->index) : NULL;
	return carrier && carrier->back;
}

void net_change_activated(connection_t *c) {
	way_t way;

	if(get_connection_way(c, &way)) {
		way_changed(&c->way, &way);
	}

	forget_sizes_due();
}

void net_change_dialling(outgoing_t *outgoing) {
	way_t way;

	memset(&outgoing->way, 0, sizeof(outgoing->way));

	if(get_outgoing_way(outgoing, &way)) {
		way_changed(&outgoing->way, &way);
	}
}

static void look_handler(void *data) {
	(void)data;
	timeout_del(&look_timer);

	int asking = 0, waiting = 0;
	way_t way;

	for list_each(connection_t, c, &connection_list) {
		if(standing(c) && get_connection_way(c, &way) && (way_changed(&c->way, &way) || is_back(&way))) {
			c->ask_it = true;
			asking++;
		}
	}

	for list_each(outgoing_t, outgoing, &outgoing_list) {
		if(!outgoing->node->connection && get_outgoing_way(outgoing, &way) && (way_changed(&outgoing->way, &way) || is_back(&way))) {
			if(outgoing->ev.cb && outgoing->wait == WAIT_CROSSED) {
				continue;       /* that wait has its reason, nothing may cut it short */
			}

			waiting++;
			outgoing->timeout = 0;
			outgoing->failed = false;

			if(outgoing->ev.cb) {
				timeout_set(&outgoing->ev, &(struct timeval) {
					0, 0
				});
				continue;       /* it waits, so it does not dial */
			}

			connection_t *dial = dial_under_way(outgoing);

			if(dial && dial->status.connecting) {
				terminate_connection(dial, false);
			}
		}
	}

	for(int i = 0; i < carrier_count; i++) {
		carriers[i].back = false;
	}

	if(!asking && !waiting) {
		return;
	}

	logger(DEBUG_ALWAYS, LOG_NOTICE, "The network changed: %d of our connections and %d of our dials go another way now", asking, waiting);
	recent_until = now.tv_sec + CHANGE_TIME;
	want_round();
}

/* Can this message mean that packets go another way? */
static bool matters(const struct nlmsghdr *h, unsigned int own) {
	switch(h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK: {
		const struct ifinfomsg *i = NLMSG_DATA(h);

		if(i->ifi_family != AF_UNSPEC || (unsigned int)i->ifi_index == own) {
			return false;
		}

		const carrier_t *carrier = find_carrier((unsigned int)i->ifi_index);
		const bool known = carrier;
		const bool was_up = known && carrier->up;
		const bool up = h->nlmsg_type == RTM_NEWLINK && (i->ifi_flags & IFF_LOWER_UP) && (i->ifi_flags & IFF_UP);
		carrier_back((unsigned int)i->ifi_index, up);
		return !known || was_up != up;  /* the first word about it can be that its cable was pulled */
	}

	case RTM_NEWADDR:
	case RTM_DELADDR: {
		const struct ifaddrmsg *i = NLMSG_DATA(h);
		return i->ifa_index != own;
	}

	case RTM_NEWROUTE:
	case RTM_DELROUTE: {
		const struct rtmsg *r = NLMSG_DATA(h);
		int left = (int)RTM_PAYLOAD(h);

		if(r->rtm_flags & RTM_F_CLONED) {
			return false;
		}

		for(const struct rtattr *a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
			unsigned int index;

			if(a->rta_type == RTA_OIF && RTA_PAYLOAD(a) >= sizeof(index)) {
				memcpy(&index, RTA_DATA(a), sizeof(index));
				return index != own;
			}
		}

		return true;
	}

	default:
		return false;
	}
}

static void signal_handler(void *data, int flags) {
	(void)data;
	(void)flags;

	union {
		struct nlmsghdr h;
		char bytes[16384];
	} buf;
	bool any = false;
	const unsigned int own = own_index();

	for(;;) {
		ssize_t len = recv(signal_fd, &buf, sizeof(buf), MSG_DONTWAIT);

		if(len < 0 && errno == EINTR) {
			continue;
		}

		if(len < 0 && errno == ENOBUFS) {
			any = true;     /* some messages are lost: look */
			continue;
		}

		if(len <= 0) {
			break;
		}

		size_t left = (size_t)len;

		for(const struct nlmsghdr *h = &buf.h; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
			any |= matters(h, own);
		}
	}

	if(any) {
		gettimeofday(&changed_at, NULL);
	}

	if(any && !look_timer.cb) {
		timeout_add(&look_timer, look_handler, &look_timer, &GATHER);
	}
}

void net_change_start(void) {
	struct sockaddr_nl sa = {
		.nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE,
	};

	ask_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	signal_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

	if(ask_fd == -1 || signal_fd == -1 || bind(signal_fd, (struct sockaddr *)&sa, sizeof(sa))) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't listen for changes of the network: %s", sockstrerror(sockerrno));
		net_change_stop();
		return;
	}

	io_add(&signal_io, signal_handler, NULL, signal_fd, IO_READ);

	/* Connections that were made before */
	for list_each(connection_t, c, &connection_list) {
		if(standing(c)) {
			net_change_activated(c);
		}
	}
}

static void stop_signal(void) {
	if(signal_io.cb) {
		io_del(&signal_io);
	}

	timeout_del(&look_timer);

	if(signal_fd != -1) {
		close(signal_fd);
	}

	if(ask_fd != -1) {
		close(ask_fd);
	}

	signal_fd = ask_fd = -1;
}

#else

/* No signal on this system yet: "tinc retry" and SIGALRM do the same */

void net_change_activated(connection_t *c) {
	(void)c;
	forget_sizes_due();
}

void net_change_dialling(outgoing_t *outgoing) {
	(void)outgoing;
}

void net_change_start(void) {
}

static void stop_signal(void) {
}

#endif

void net_change_stop(void) {
	stop_signal();
	timeout_del(&round_timer);
	free(carriers);
	carriers = NULL;
	carrier_count = 0;
	last_round = recent_until = probe_until = 0;
}

bool net_change_last(struct timeval *when) {
	*when = changed_at;
#ifdef HAVE_LINUX
	return signal_fd != -1;
#else
	return false;
#endif
}
