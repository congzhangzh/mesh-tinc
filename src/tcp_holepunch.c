/*
    tcp_holepunch.c -- TCP hole punching (TCP simultaneous open) for meta connections
    See TCPHolePunch in the manual.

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
   Two nodes behind NATs cannot reach each other's listening port, so tinc relays their
   traffic through a third node. Both of them do reach that third node, though, and it
   sees the public address their NAT maps their listening port to (every outgoing
   meta connection is bound to the listen port while TCPHolePunch is on). When a
   node runs out of addresses to dial for a node it wants a meta connection with,
   it asks that node, through the meta graph, to dial it back; both then dial each
   other's public address from their listen port at about the same time. Each NAT
   sees its own node's SYN go out first and lets the other's SYN in as the reply:
   the two SYNs make one TCP connection (simultaneous open, RFC 793 section 3.4).
*/

#include "system.h"

#include "connection.h"
#include "edge.h"
#include "event.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "conf.h"
#include "device.h"
#include "xalloc.h"

#include "node.h"
#include "protocol.h"
#include "tcp_holepunch.h"

#ifdef HAVE_TCP_HOLEPUNCH
#include <ifaddrs.h>
#include <net/if.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#include <sys/ioctl.h>
#include <netinet6/in6_var.h>
#define HAVE_IN6_IFF_FLAGS
#endif
#endif

bool tcp_holepunch = false;

/* At most one request per node this often. The outgoing retry backoff (5, 10, 15 s ...)
   paces the requests anyway; this only guards against bursts. */
static const time_t punch_req_interval = 5;

/* An answer to a request older than this is stale: we no longer wait for it. */
static const time_t punch_ans_window = 30;

/* Our own address as the node next to us on the way to n sees it, with our TCP port.
   The edge that node made for its connection with us holds the address it saw;
   the port in an edge is our UDP port, so the TCP port is set here. */
static bool seen_address(const node_t *n, sockaddr_t *sa) {
	const connection_t *c = n->nexthop ? n->nexthop->connection : NULL;

	if(!c || !c->edge || !c->edge->reverse) {
		return false;
	}

	*sa = c->edge->reverse->address;

	if(sa->sa.sa_family != AF_INET && sa->sa.sa_family != AF_INET6) {
		return false;
	}

	sockaddr_setport(sa, myport.tcp);
	return true;
}

/* Only dial an address some node in the graph saw n at: a request cannot make us
   dial an arbitrary host. The port is n's own business (its TCP port). */
static bool seen_by_someone(const node_t *n, const sockaddr_t *sa) {
	for splay_each(edge_t, e, &n->edge_tree) {
		if(e->reverse && !sockaddrcmp_noport(&e->reverse->address, sa)) {
			return true;
		}
	}

	return false;
}

/* ---- IPv6 candidates --------------------------------------------------------------
   There is no NAT on IPv6: an address on our interface is the address others reach us at,
   only a stateful firewall may stand in the way, and our own SYN to the peer opens ours.
   So each side offers up to PUNCH_V6_MAX of its global IPv6 addresses, and both dial the
   same address pairs in the same order (see punch_step), so that the two SYNs of a pair
   meet as one connection. */

/* PunchAddress lines: offer these instead of the addresses found on the interfaces */
static sockaddr_t punch_address[PUNCH_V6_MAX];
static int punch_addresses;

/* Filled by gather_my_v6() */
static sockaddr_t my_v6[PUNCH_V6_MAX];
static int my_nv6;

void punch_read_config(void) {
	punch_addresses = 0;

	for(config_t *cfg = lookup_config(&config_tree, "PunchAddress"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		sockaddr_t sa = str2sockaddr(cfg->value, "0");

		if(sa.sa.sa_family != AF_INET6) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "PunchAddress %s is not an IPv6 address, ignored", cfg->value);
			sockaddrfree(&sa);
			continue;
		}

		if(punch_addresses == PUNCH_V6_MAX) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "More than %d PunchAddress lines, %s ignored", PUNCH_V6_MAX, cfg->value);
			continue;
		}

		punch_address[punch_addresses++] = sa;
	}
}

#ifdef HAVE_TCP_HOLEPUNCH
/* Global unicast (2000::/3): not loopback, link-local, ULA or multicast */
static bool v6_global(const struct in6_addr *a) {
	return (a->s6_addr[0] & 0xe0) == 0x20;
}

/* Our own tunnel and other tunnels (a proxy's TUN, utun, WireGuard ...): their addresses
   only mean something inside them. */
static bool tunnel_interface(const char *name) {
	static const char *const prefixes[] = {"tun", "tap", "utun", "wg", "tailscale", "zt", "ppp", "ipsec", "gif", "stf", NULL};

	if(iface && !strcmp(name, iface)) {
		return true;
	}

	for(int i = 0; prefixes[i]; i++) {
		if(!strncmp(name, prefixes[i], strlen(prefixes[i]))) {
			return true;
		}
	}

	return false;
}

/* 0 = not usable, 1 = last resort (temporary or deprecated), 2 = good */
static int v6_rank(const char *ifname, const struct sockaddr_in6 *sin6) {
	if(!v6_global(&sin6->sin6_addr) || tunnel_interface(ifname)) {
		return 0;
	}

#ifdef HAVE_IN6_IFF_FLAGS
	int s = socket(AF_INET6, SOCK_DGRAM, 0);

	if(s >= 0) {
		struct in6_ifreq ifr;
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
		ifr.ifr_addr = *sin6;
		int flags = ioctl(s, SIOCGIFAFLAG_IN6, &ifr) == 0 ? ifr.ifr_ifru.ifru_flags6 : 0;
		close(s);

		if(flags & (IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED | IN6_IFF_DETACHED)) {
			return 0;
		}

		if(flags & (IN6_IFF_TEMPORARY | IN6_IFF_DEPRECATED)) {
			return 1;
		}
	}

#endif
	return 2;
}

#ifdef __linux__
/* /proc/net/if_inet6 also tells which addresses are temporary or deprecated */
static bool linux_v6_flags(const struct in6_addr *a, unsigned *flags) {
	FILE *f = fopen("/proc/net/if_inet6", "r");

	if(!f) {
		return false;
	}

	char hex[33], name[IF_NAMESIZE + 1];
	unsigned idx, plen, scope, fl;
	bool found = false;

	while(fscanf(f, "%32s %x %x %x %x %16s", hex, &idx, &plen, &scope, &fl, name) == 6) {
		struct in6_addr b;

		for(int i = 0; i < 16; i++) {
			unsigned byte;
			sscanf(hex + 2 * i, "%2x", &byte);
			b.s6_addr[i] = (uint8_t)byte;
		}

		if(!memcmp(&b, a, sizeof(b))) {
			*flags = fl;
			found = true;
			break;
		}
	}

	fclose(f);
	return found;
}
#endif
#endif

/* Fill my_v6 with what we offer: the PunchAddress lines, else up to PUNCH_V6_MAX global
   IPv6 addresses of our interfaces, good ones first; nothing if we do not listen on IPv6. */
static bool listening_on_v6(void) {
	for(int i = 0; i < listen_sockets; i++) {
		if(listen_socket[i].sa.sa.sa_family == AF_INET6) {
			return true;
		}
	}

	return false;
}

static void gather_my_v6(void) {
	my_nv6 = 0;

	/* Nothing to offer if nobody can dial us there (AddressFamily = ipv4) */
	if(!listening_on_v6()) {
		return;
	}

	if(punch_addresses) {
		for(int i = 0; i < punch_addresses; i++) {
			my_v6[my_nv6++] = punch_address[i];
		}

		return;
	}

#ifdef HAVE_TCP_HOLEPUNCH
	struct ifaddrs *ifa_list;

	if(getifaddrs(&ifa_list)) {
		return;
	}

	for(int want = 2; want >= 1 && my_nv6 < PUNCH_V6_MAX; want--) {
		for(struct ifaddrs *ifa = ifa_list; ifa && my_nv6 < PUNCH_V6_MAX; ifa = ifa->ifa_next) {
			if(!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6 || !(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) {
				continue;
			}

			const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
			int rank = v6_rank(ifa->ifa_name, sin6);
#ifdef __linux__
			unsigned fl;

			if(rank == 2 && linux_v6_flags(&sin6->sin6_addr, &fl)) {
				if(fl & (0x40 | 0x08)) {        /* IFA_F_TENTATIVE, IFA_F_DADFAILED */
					rank = 0;
				} else if(fl & (0x01 | 0x20)) { /* IFA_F_TEMPORARY, IFA_F_DEPRECATED */
					rank = 1;
				}
			}

#endif

			if(rank != want) {
				continue;
			}

			sockaddr_t sa;
			memset(&sa, 0, sizeof(sa));
			sa.in6 = *sin6;
			sa.in6.sin6_port = 0;
			bool dup = false;

			for(int i = 0; i < my_nv6; i++) {
				dup |= !sockaddrcmp_noport(&my_v6[i], &sa);
			}

			if(!dup) {
				my_v6[my_nv6++] = sa;
			}
		}
	}

	freeifaddrs(ifa_list);
#endif
}

/* A connection to n that is still connecting or authenticating: dialling again now
   would only race with it. */
static bool connection_pending(const node_t *n) {
	for list_each(connection_t, c, &connection_list) {
		if(!c->edge && c->name && !strcmp(c->name, n->name)) {
			return true;
		}
	}

	return false;
}

static bool can_punch(node_t *n) {
	return tcp_holepunch
	       && n != myself
	       && !n->connection
	       && n->status.reachable
	       && proxytype == PROXY_NONE
	       /* TCPPull = no: dial it only at its Address lines, never at what others say */
	       && node_knob(n, KNOB_TCP_PULL)
	       && n->nexthop && n->nexthop->connection
	       /* The punched connection must use SPTPS, whose roles we can choose (see id_h) */
	       && node_read_ecdsa_public_key(n)
	       && !connection_pending(n);
}

static bool send_punch(node_t *to, int reqno) {
	sockaddr_t sa;

	if(!seen_address(to, &sa)) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP hole punch: no node next to us has seen our address yet, not punching to %s", to->name);
		return false;
	}

	char *host, *port;
	sockaddr2str(&sa, &host, &port);

	/* Our IPv6 candidates, only to a node DirectPath names: it is the one that will dial them */
	char v6[PUNCH_V6_MAX * (INET6_ADDRSTRLEN + 16) + 1] = "";
	my_nv6 = 0;

	if(to->direct_path != DIRECT_PATH_UDP) {
		gather_my_v6();

		for(int i = 0; i < my_nv6; i++) {
			sockaddr_t a = my_v6[i];
			sockaddr_setport(&a, myport.tcp);
			char *h, *p;
			sockaddr2str(&a, &h, &p);
			size_t len = strlen(v6);
			snprintf(v6 + len, sizeof(v6) - len, " 6 %s %s", h, p);
			free(h);
			free(p);
		}
	}

	logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: %s %s, we are at %s port %s%s%s", reqno == REQ_TCP_PUNCH ? "asking" : "answering", to->name, host, port, *v6 ? ", IPv6 candidates:" : "", v6);
	bool result = send_request(to->nexthop->connection, "%d %s %s %d %s %s%s", REQ_KEY, myself->name, to->name, reqno, host, port, v6);
	free(host);
	free(port);
	return result;
}

/* The order of the IPv6 pairs, {asker's candidate, answerer's candidate}: both ends walk it
   in step, so at each step both dial the same pair and the two SYNs meet. */
static const uint8_t punch_pairs[][2] = {{0, 0}, {0, 1}, {1, 0}, {1, 1}, {0, 2}, {2, 0}, {1, 2}, {2, 1}, {2, 2}};

/* One step of the punch schedule: the next IPv6 pair, then the address the graph saw it at. */
static void punch_step(void *data) {
	node_t *n = data;

	if(n->connection || !tcp_holepunch || !n->status.reachable) {
		timeout_del(&n->punch_timer);
		return;
	}

	if(connection_pending(n)) {
		/* the last dial is still connecting or authenticating: look again in a moment */
		timeout_add(&n->punch_timer, punch_step, n, &(struct timeval) {
			2, 0
		});
		return;
	}

	if(!can_punch(n)) {
		timeout_del(&n->punch_timer);
		return;
	}

	int askers = n->punch_asker ? n->punch_nmine : n->punch_npeer6;
	int answerers = n->punch_asker ? n->punch_npeer6 : n->punch_nmine;
	int pairs = 0;

	for(size_t i = 0; i < sizeof(punch_pairs) / sizeof(*punch_pairs) && pairs < PUNCH_PAIRS_MAX; i++) {
		if(punch_pairs[i][0] >= askers || punch_pairs[i][1] >= answerers) {
			continue;
		}

		if(pairs++ == n->punch_step) {
			int mine = n->punch_asker ? punch_pairs[i][0] : punch_pairs[i][1];
			int theirs = n->punch_asker ? punch_pairs[i][1] : punch_pairs[i][0];
			n->punch_step++;
			do_punch_connection(n, &n->punch_v6[theirs], &n->punch_mine[mine]);
			timeout_add(&n->punch_timer, punch_step, n, &(struct timeval) {
				PUNCH_STEP_SECONDS, 0
			});
			return;
		}
	}

	timeout_del(&n->punch_timer);

	if(n->punch_step == pairs) {
		n->punch_step++;

		if(n->punch_v4.sa.sa_family != AF_UNSPEC) {
			do_punch_connection(n, &n->punch_v4, NULL);
		}
	}
}

static void punch_start(node_t *n, const sockaddr_t *v6, int nv6, const sockaddr_t *v4, bool asker) {
	timeout_del(&n->punch_timer);

	for(int i = 0; i < nv6; i++) {
		n->punch_v6[i] = v6[i];
	}

	n->punch_npeer6 = (uint8_t)nv6;

	/* What we offered it (the same addresses: send_punch gathered them a moment ago) */
	my_nv6 = 0;

	if(nv6 && n->direct_path != DIRECT_PATH_UDP) {
		gather_my_v6();
	}

	for(int i = 0; i < my_nv6; i++) {
		n->punch_mine[i] = my_v6[i];
	}

	n->punch_nmine = (uint8_t)my_nv6;
	memset(&n->punch_v4, 0, sizeof(n->punch_v4));

	if(v4) {
		n->punch_v4 = *v4;
	}

	n->punch_asker = asker;
	n->punch_step = 0;
	punch_step(n);
}

static const char *const direct_path_names[] = {"udp", "udp,tcp", "tcp,udp", "tcp"};

/* "udp", "udp,tcp", "tcp,udp" or "tcp"; case and blanks around the comma do not matter. */
bool parse_direct_path(const char *value, uint8_t *direct_path) {
	char buf[16];
	size_t len = 0;

	for(const char *p = value; *p; p++) {
		if(*p == ' ' || *p == '\t') {
			continue;
		}

		if(len + 1 >= sizeof(buf)) {
			return false;
		}

		buf[len++] = (char)tolower((unsigned char) * p);
	}

	buf[len] = 0;

	for(size_t i = 0; i < sizeof(direct_path_names) / sizeof(*direct_path_names); i++) {
		if(!strcmp(buf, direct_path_names[i])) {
			*direct_path = (uint8_t)i;
			return true;
		}
	}

	return false;
}

const char *direct_path_name(uint8_t direct_path) {
	return direct_path < sizeof(direct_path_names) / sizeof(*direct_path_names) ? direct_path_names[direct_path] : "?";
}

/* Our own data to `to` goes over TCP: always with DirectPath = tcp, and with tcp,udp
   while there is a direct meta connection to it. */
bool direct_path_data_over_tcp(const node_t *to) {
	return to->direct_path == DIRECT_PATH_TCP
	       || (to->direct_path == DIRECT_PATH_TCP_UDP && to->connection && to->nexthop == to);
}

/* Called from try_tx() whenever we send n data: punch a direct TCP connection to n when its
   DirectPath says so. Needs TCPHolePunch on both ends; every request is guarded by can_punch(). */
void direct_path_tick(node_t *n) {
	if(n->direct_path == DIRECT_PATH_UDP || n->connection) {
		n->udp_wait_since = 0;
		return;
	}

	if(n->direct_path == DIRECT_PATH_UDP_TCP) {
		if(n->status.udp_confirmed) {
			n->udp_wait_since = 0;
			return;
		}

		if(!n->udp_wait_since) {
			n->udp_wait_since = now.tv_sec;
			return;
		}

		if(now.tv_sec - n->udp_wait_since < DIRECT_PATH_UDP_GRACE) {
			return;
		}
	}

	if(!tcp_holepunch || now.tv_sec - n->last_punch_try < DIRECT_PATH_RETRY) {
		return;
	}

	n->last_punch_try = now.tv_sec;
	logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: DirectPath = %s for %s, no direct connection%s", direct_path_name(n->direct_path), n->name, n->direct_path == DIRECT_PATH_UDP_TCP ? " and no UDP" : "");
	send_punch_request(n);
}

/* Called when an outgoing connection to n ran out of addresses to dial. */
void send_punch_request(node_t *n) {
	if(!can_punch(n) || now.tv_sec - n->last_punch_req < punch_req_interval) {
		return;
	}

	if(send_punch(n, REQ_TCP_PUNCH)) {
		n->last_punch_req = now.tv_sec;
	}
}

/* REQ_TCP_PUNCH and ANS_TCP_PUNCH addressed to us. Always returns true: a request we
   cannot act on is no reason to close the meta connection it came in on. */
bool tcp_punch_h(node_t *from, int reqno, const char *request) {
	char host[MAX_STRING_SIZE];
	char port[MAX_STRING_SIZE];

	int off = 0;

	if(sscanf(request, "%*d %*s %*s %*d " MAX_STRING " " MAX_STRING "%n", host, port, &off) != 2 || !off) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s)", "TCP hole punch", from->name, from->hostname);
		return true;
	}

	/* Its IPv6 candidates: " 6 <address> <port>" each; other kinds are for later versions */
	sockaddr_t v6[PUNCH_V6_MAX];
	int nv6 = 0;
	const char *p = request + off;
	char kind[8], h[MAX_STRING_SIZE], pt[MAX_STRING_SIZE];
	int used = 0;

	while(nv6 < PUNCH_V6_MAX && sscanf(p, " %7s " MAX_STRING " " MAX_STRING "%n", kind, h, pt, &used) == 3 && used) {
		p += used;

		if(strcmp(kind, "6")) {
			continue;
		}

		sockaddr_t c6 = str2sockaddr(h, pt);

		if(c6.sa.sa_family != AF_INET6 || IN6_IS_ADDR_UNSPECIFIED(&c6.in6.sin6_addr) || IN6_IS_ADDR_MULTICAST(&c6.in6.sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&c6.in6.sin6_addr) || !c6.in6.sin6_port) {
			sockaddrfree(&c6);
			continue;
		}

		v6[nv6++] = c6;
	}

	sockaddr_t sa = str2sockaddr(host, port);

	if(sa.sa.sa_family != AF_INET && sa.sa.sa_family != AF_INET6) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): %s", "TCP hole punch", from->name, from->hostname, "invalid address");
		return true;
	}

	const char *what = reqno == REQ_TCP_PUNCH ? "request" : "answer";

	if(!tcp_holepunch) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP hole punch: ignoring the %s of %s, TCPHolePunch is off", what, from->name);
		return true;
	}

	logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: %s from %s, it is at %s port %s", what, from->name, host, port);

	if(!can_punch(from)) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP hole punch: not dialling %s (connected, connecting, TCPPull = no or no key)", from->name);
		return true;
	}

	/* Addresses nobody saw it at: only for a node we want a direct path to */
	if(nv6 && from->direct_path == DIRECT_PATH_UDP) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: ignoring the IPv6 candidates of %s, no DirectPath for it", from->name);
		nv6 = 0;
	}

	bool seen = seen_by_someone(from, &sa);

	if(!seen) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "TCP hole punch: no node saw %s at %s, not dialling it there", from->name, host);

		if(!nv6) {
			return true;
		}
	}

	if(reqno == REQ_TCP_PUNCH) {
		if(now.tv_sec - from->last_punch_ans < punch_req_interval) {
			return true;
		}

		from->last_punch_ans = now.tv_sec;

		/* Answer first: the answer makes it dial us, and our SYN, sent right after,
		   opens our NAT for its SYN. Its own NAT may drop our first SYN, which is
		   fine: TCP sends it again, and by then its SYN has opened that NAT. */
		if(!send_punch(from, ANS_TCP_PUNCH)) {
			return true;
		}
	} else if(now.tv_sec - from->last_punch_req > punch_ans_window) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "TCP hole punch: %s answered a request we did not send (recently)", from->name);
		return true;
	}

	punch_start(from, v6, nv6, seen ? &sa : NULL, reqno == ANS_TCP_PUNCH);
	return true;
}
