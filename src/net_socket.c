/*
    net_socket.c -- Handle various kinds of sockets.
    Copyright (C) 1998-2005 Ivo Timmermans,
                  2000-2018 Guus Sliepen <guus@tinc-vpn.org>
                  2006      Scott Lamb <slamb@slamb.org>
                  2009      Florian Forster <octo@verplant.org>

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

#include "system.h"

#include "address_cache.h"
#include "conf.h"
#include "connection.h"
#include "crypto.h"
#include "list.h"
#include "logger.h"
#include "lookup.h"
#include "names.h"
#include "net.h"
#include "netutl.h"
#include "protocol.h"
#include "tcp_holepunch.h"
#include "path_order.h"
#include "utils.h"
#include "xalloc.h"

int addressfamily = AF_UNSPEC;
int maxtimeout = 900;
int seconds_till_retry = 5;
int udp_rcvbuf = 1024 * 1024;
int udp_sndbuf = 1024 * 1024;
bool udp_rcvbuf_warnings;
bool udp_sndbuf_warnings;
int max_connection_burst = 10;
int fwmark;

listen_socket_t listen_socket[MAXSOCKETS];
int listen_sockets;
#ifndef HAVE_WINDOWS
io_t unix_socket;
#endif

static const struct timeval NAME_PATIENCE = {1, 0};     /* how long a round waits at its end for a name it asked */

static void free_outgoing(outgoing_t *outgoing) {
	timeout_del(&outgoing->ev);
	free(outgoing->tried.address);
	free(outgoing->late.address);
	free(outgoing);
}

list_t outgoing_list = {
	.head = NULL,
	.tail = NULL,
	.count = 0,
	.delete = (list_action_t)free_outgoing,
};

/* Setup sockets */

static void configure_tcp(connection_t *c) {
	int option;

#ifdef O_NONBLOCK
	int flags = fcntl(c->socket, F_GETFL);

	if(fcntl(c->socket, F_SETFL, flags | O_NONBLOCK) < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "fcntl for %s fd %d: %s", c->hostname, c->socket, strerror(errno));
	}

#elif defined(WIN32)
	unsigned long arg = 1;

	if(ioctlsocket(c->socket, FIONBIO, &arg) != 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "ioctlsocket for %s fd %d: %s", c->hostname, c->socket, sockstrerror(sockerrno));
	}

#endif

#if defined(TCP_NODELAY)
	option = 1;
	setsockopt(c->socket, IPPROTO_TCP, TCP_NODELAY, (void *)&option, sizeof(option));
#endif

#if defined(IP_TOS) && defined(IPTOS_LOWDELAY)
	option = IPTOS_LOWDELAY;
	setsockopt(c->socket, IPPROTO_IP, IP_TOS, (void *)&option, sizeof(option));
#endif

#if defined(IPV6_TCLASS) && defined(IPTOS_LOWDELAY)
	option = IPTOS_LOWDELAY;
	setsockopt(c->socket, IPPROTO_IPV6, IPV6_TCLASS, (void *)&option, sizeof(option));
#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(c->socket, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif
}

/* Bind an outgoing socket to the BindToAddress address of its family, if there is exactly one.
   With listen_port (TCPHolePunch), also bind it to the port we listen on, any address
   if there is no BindToAddress: a NAT that keeps the source port then shows every node
   the same public port for us, and that is the port a hole punch dials. */
static bool bind_to_interface(int sd) {
	char *iface;

#if defined(SOL_SOCKET) && defined(SO_BINDTODEVICE)
	struct ifreq ifr;
	int status;
#endif /* defined(SOL_SOCKET) && defined(SO_BINDTODEVICE) */

	if(!get_config_string(lookup_config(&config_tree, "BindToInterface"), &iface)) {
		return true;
	}

#if defined(SOL_SOCKET) && defined(SO_BINDTODEVICE)
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ);
	ifr.ifr_name[IFNAMSIZ - 1] = 0;

	status = setsockopt(sd, SOL_SOCKET, SO_BINDTODEVICE, (void *)&ifr, sizeof(ifr));

	if(status) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Can't bind to interface %s: %s", iface,
		       sockstrerror(sockerrno));
		return false;
	}

#else /* if !defined(SOL_SOCKET) || !defined(SO_BINDTODEVICE) */
	(void)sd;
	logger(DEBUG_ALWAYS, LOG_WARNING, "%s not supported on this platform", "BindToInterface");
#endif

	return true;
}

static bool bind_to_address(connection_t *c, bool listen_port) {
	int s = -1;

	for(int i = 0; i < listen_sockets && listen_socket[i].bindto; i++) {
		if(listen_socket[i].sa.sa.sa_family != c->address.sa.sa_family) {
			continue;
		}

		if(s >= 0) {
			return false;
		}

		s = i;
	}

	if(s < 0 && !listen_port) {
		return false;
	}

	sockaddr_t sa;

	if(s >= 0) {
		sa = listen_socket[s].sa;
	} else {
		memset(&sa, 0, sizeof(sa));
		sa.sa.sa_family = c->address.sa.sa_family;
	}

	if(sa.sa.sa_family == AF_INET) {
		sa.in.sin_port = 0;
	} else if(sa.sa.sa_family == AF_INET6) {
		sa.in6.sin6_port = 0;
	} else {
		return false;
	}

#ifdef HAVE_TCP_HOLEPUNCH

	if(listen_port) {
		/* Both the listening socket and this one carry SO_REUSEPORT, so they may share the port */
		int option = 1;
		setsockopt(c->socket, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
		setsockopt(c->socket, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
		sockaddr_setport(&sa, myport.tcp);
	}

#endif

	if(bind(c->socket, &sa.sa, SALEN(sa.sa))) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "Can't bind outgoing socket%s: %s", listen_port ? " to our listen port" : "", sockstrerror(sockerrno));
		return false;
	}

	return true;
}

static bool try_bind(int nfd, const sockaddr_t *sa, const char *type) {
	if(!bind(nfd, &sa->sa, SALEN(sa->sa))) {
		return true;
	}

	closesocket(nfd);
	char *addrstr = sockaddr2hostname(sa);
	logger(DEBUG_ALWAYS, LOG_ERR, "Can't bind to %s/%s: %s", addrstr, type, sockstrerror(sockerrno));
	free(addrstr);
	return false;
}

int setup_listen_socket(const sockaddr_t *sa) {
	int nfd;
	int option;

	nfd = socket(sa->sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

	if(nfd < 0) {
		logger(DEBUG_STATUS, LOG_ERR, "Creating metasocket failed: %s", sockstrerror(sockerrno));
		return -1;
	}

#ifdef FD_CLOEXEC
	fcntl(nfd, F_SETFD, FD_CLOEXEC);
#endif

	/* Optimize TCP settings */

	option = 1;
	setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));

#ifdef HAVE_TCP_HOLEPUNCH

	/* TCPHolePunch dials out from the port we listen on (see bind_to_address) */
	if(tcp_holepunch) {
		setsockopt(nfd, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
	}

#endif

#if defined(IPV6_V6ONLY)

	if(sa->sa.sa_family == AF_INET6) {
		setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#else
#warning IPV6_V6ONLY not defined
#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(nfd, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif

	if(!bind_to_interface(nfd)) {
		closesocket(nfd);
		return -1;
	}

	if(!try_bind(nfd, sa, "tcp")) {
		return -1;
	}

	if(listen(nfd, 3)) {
		closesocket(nfd);
		logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "listen", sockstrerror(sockerrno));
		return -1;
	}

	return nfd;
}

static void set_udp_buffer(int nfd, int type, const char *name, int size, bool warnings) {
	if(!size) {
		return;
	}

	if(setsockopt(nfd, SOL_SOCKET, type, (void *)&size, sizeof(size))) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't set UDP %s to %i: %s", name, size, sockstrerror(sockerrno));
		return;
	}

	if(!warnings) {
		return;
	}

	// The system may cap the requested buffer size.
	// Read back the value and check if it is now as requested.
	int actual = -1;
	socklen_t optlen = sizeof(actual);

	if(getsockopt(nfd, SOL_SOCKET, type, (void *)&actual, &optlen)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't read back UDP %s: %s", name, sockstrerror(sockerrno));
	} else if(optlen != sizeof(actual)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't read back UDP %s: unexpected returned optlen %d", name, (int)optlen);
	} else if(actual < size) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't set UDP %s to %i, the system set it to %i instead", name, size, actual);
	}
}

int setup_vpn_in_socket(const sockaddr_t *sa) {
	int nfd;
	int option;

	nfd = socket(sa->sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

	if(nfd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Creating UDP socket failed: %s", sockstrerror(sockerrno));
		return -1;
	}

#ifdef FD_CLOEXEC
	fcntl(nfd, F_SETFD, FD_CLOEXEC);
#endif

#ifdef O_NONBLOCK
	{
		int flags = fcntl(nfd, F_GETFL);

		if(fcntl(nfd, F_SETFL, flags | O_NONBLOCK) < 0) {
			closesocket(nfd);
			logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "fcntl",
			       strerror(errno));
			return -1;
		}
	}
#elif defined(WIN32)
	{
		unsigned long arg = 1;

		if(ioctlsocket(nfd, FIONBIO, &arg) != 0) {
			closesocket(nfd);
			logger(DEBUG_ALWAYS, LOG_ERR, "Call to `%s' failed: %s", "ioctlsocket", sockstrerror(sockerrno));
			return -1;
		}
	}
#endif

	option = 1;
	setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
	setsockopt(nfd, SOL_SOCKET, SO_BROADCAST, (void *)&option, sizeof(option));

	set_udp_buffer(nfd, SO_RCVBUF, "SO_RCVBUF", udp_rcvbuf, udp_rcvbuf_warnings);
	set_udp_buffer(nfd, SO_SNDBUF, "SO_SNDBUF", udp_sndbuf, udp_sndbuf_warnings);

#if defined(IPV6_V6ONLY)

	if(sa->sa.sa_family == AF_INET6) {
		setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#endif

#if defined(IP_DONTFRAG) && !defined(IP_DONTFRAGMENT)
#define IP_DONTFRAGMENT IP_DONTFRAG
#endif

#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = IP_PMTUDISC_DO;
		setsockopt(nfd, IPPROTO_IP, IP_MTU_DISCOVER, (void *)&option, sizeof(option));
	}

#elif defined(IP_DONTFRAGMENT)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = 1;
		setsockopt(nfd, IPPROTO_IP, IP_DONTFRAGMENT, (void *)&option, sizeof(option));
	}

#endif

#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = IPV6_PMTUDISC_DO;
		setsockopt(nfd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (void *)&option, sizeof(option));
	}

#elif defined(IPV6_DONTFRAG)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = 1;
		setsockopt(nfd, IPPROTO_IPV6, IPV6_DONTFRAG, (void *)&option, sizeof(option));
	}

#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(nfd, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif

	if(!bind_to_interface(nfd)) {
		closesocket(nfd);
		return -1;
	}

	if(!try_bind(nfd, sa, "udp")) {
		return -1;
	}

	return nfd;
} /* int setup_vpn_in_socket */

static bool in_list(const address_list_t *list, const sockaddr_t *sa) {
	for(int i = 0; i < list->count; i++) {
		if(!sockaddrcmp(&list->address[i], sa)) {
			return true;
		}
	}

	return false;
}

static void add_to_list(address_list_t *list, const sockaddr_t *sa) {
	if(!in_list(list, sa)) {
		list->address = xrealloc(list->address, (list->count + 1) * sizeof(*list->address));
		memset(&list->address[list->count], 0, sizeof(*list->address));
		memcpy(&list->address[list->count++], sa, SALEN(sa->sa));
	}
}

static void retry_outgoing_handler(void *data) {
	outgoing_t *outgoing = data;
	node_t *n = outgoing->node;

	/* This round starts with the remembered addresses again: the name in an Address line
	   may not resolve (no working DNS without the VPN).
	   Not at the end of the failed round: if the peer connects to us meanwhile and that
	   connection is lost, we would dial at once instead of waiting, and two nodes with a
	   ConnectTo for each other keep replacing each other's connections. For the same
	   reason not while we are connected.
	   Not with TCPHolePunch: a plain dial then leaves from our listen port, so a dial
	   to the peer's public address in every round holds the four-tuple the punch needs. */
	if(!tcp_holepunch && !n->connection && n->address_cache) {
		reset_address_cache(n->address_cache);
	}

	setup_outgoing_connection(outgoing, true);
}

void retry_outgoing(outgoing_t *outgoing) {
	/* Just after a change of network: the line can be up before what is behind it answers */
	const bool changed = net_change_recent();
	const bool soon = changed || outgoing->quick > 0;
	const bool restarts = outgoing->lost && now.tv_sec - outgoing->lost < RESTART_TIME;

	outgoing->timeout = restarts ? 5 : outgoing->timeout + 5;

	if(outgoing->timeout > maxtimeout) {
		outgoing->timeout = maxtimeout;
	}

	timeout_add(&outgoing->ev, retry_outgoing_handler, outgoing, &(struct timeval) {
		/* Everybody lost the same center at the same moment: they do not all come back in one */
		soon ? 1 : outgoing->timeout, restarts ? (long)prng(500000) : jitter()
	});
	outgoing->wait = WAIT_ROUND;
	outgoing->failed = true;
	outgoing->next_round = outgoing->ev.tv;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Trying to re-establish outgoing connection in %d seconds", soon ? 1 : outgoing->timeout);

	if(soon) {
		outgoing->timeout -= MIN(outgoing->timeout, 5);
	}

	if(outgoing->quick > 0) {
		outgoing->quick--;
	}
}

/* Our dial and the peer's crossed, and we lost the connection. If both ends dial again at once,
   the next two dials cross as well. So the names decide: the first one dials at once, the other
   one waits 3 seconds for it. A peer that does not know this rule dials at once too: if the dials
   cross again, the first one waits as well, 1 second.
   If the peer is already setting up its next connection, there is nothing to dial: we wait for it.
   outgoing->timeout stays as it is: this is not a failed round. */
void retry_outgoing_crossed(outgoing_t *outgoing, bool peer_connecting) {
	bool again = outgoing->crossed && now.tv_sec - outgoing->crossed < CROSSED_TIME;
	struct timeval wait = {3, (int)prng(500000)};

	if(strcmp(myself->name, outgoing->node->name) < 0) {
		wait.tv_sec = 1;

		if(!peer_connecting && !again) {
			wait.tv_sec = wait.tv_usec = 0;
		}
	}

	if(!peer_connecting) {
		outgoing->crossed = now.tv_sec;
	}

	timeout_add(&outgoing->ev, retry_outgoing_handler, outgoing, &wait);
	outgoing->wait = WAIT_CROSSED;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "The connections with %s replaced each other, dialling again in %d seconds", outgoing->node->name, (int)wait.tv_sec);
}

void finish_connecting(connection_t *c) {
	logger(DEBUG_CONNECTIONS, LOG_INFO, "Connected to %s (%s)", c->name, c->hostname);

	c->last_ping_time = now.tv_sec;
	c->status.connecting = false;

	send_id(c);
}

static void do_outgoing_pipe(connection_t *c, const char *command) {
#ifndef HAVE_WINDOWS
	int fd[2];

	if(socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create socketpair: %s", sockstrerror(sockerrno));
		return;
	}

	if(fork()) {
		c->socket = fd[0];
		close(fd[1]);
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Using proxy %s", command);
		return;
	}

	close(0);
	close(1);
	close(fd[0]);
	dup2(fd[1], 0);
	dup2(fd[1], 1);
	close(fd[1]);

	// Other filedescriptors should be closed automatically by CLOEXEC

	char *host = NULL;
	char *port = NULL;

	sockaddr2str(&c->address, &host, &port);
	setenv("REMOTEADDRESS", host, true);
	setenv("REMOTEPORT", port, true);
	setenv("NAME", myself->name, true);

	if(c->name) {
		setenv("NODE", c->name, true);
	}

	if(netname) {
		setenv("NETNAME", netname, true);
	}

	int result = system(command);

	if(result < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not execute %s: %s", command, strerror(errno));
	} else if(result) {
		logger(DEBUG_ALWAYS, LOG_ERR, "%s exited with non-zero status %d", command, result);
	}

	exit(result);
#else
	(void)c;
	(void)command;
	logger(DEBUG_ALWAYS, LOG_ERR, "Proxy type exec not supported on this platform!");
	return;
#endif
}

static void handle_meta_write(connection_t *c) {
	if(c->outbuf.len <= c->outbuf.offset) {
		return;
	}

	ssize_t outlen = send(c->socket, c->outbuf.data + c->outbuf.offset, c->outbuf.len - c->outbuf.offset, 0);

	if(outlen <= 0) {
		if(outlen == 0 || sockwouldblock(sockerrno)) {
			logger(DEBUG_META, LOG_DEBUG, "Sending %d bytes to %s (%s) would block", c->outbuf.len - c->outbuf.offset, c->name, c->hostname);
			return;
		} else if(sockerrno == EPIPE) {
			logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection closed by %s (%s)", c->name, c->hostname);
		} else {
			logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not send %d bytes of data to %s (%s): %s", c->outbuf.len - c->outbuf.offset, c->name, c->hostname, sockstrerror(sockerrno));
		}

		terminate_connection(c, c->edge);
		return;
	}

	buffer_read(&c->outbuf, outlen);

	if(!c->outbuf.len) {
		io_set(&c->io, IO_READ);
	}
}

/* Send now what the event loop would send on its next turn, as far as the socket takes it:
   for use before something that makes tincd wait. Errors are left to the event loop. */
void flush_meta(connection_t *c) {
	while(c->outbuf.len > c->outbuf.offset) {
		ssize_t outlen = send(c->socket, c->outbuf.data + c->outbuf.offset, c->outbuf.len - c->outbuf.offset, 0);

		if(outlen <= 0) {
			return;
		}

		buffer_read(&c->outbuf, outlen);
	}
}

static void handle_meta_io(void *data, int flags) {
	connection_t *c = data;

	if(c->status.connecting) {
		/*
		   The event loop does not protect against spurious events. Verify that we are actually connected
		   by issuing an empty send() call.

		   Note that the behavior of send() on potentially unconnected sockets differ between platforms:
		   +------------+-----------+-------------+-----------+
		   |   Event    |   POSIX   |    Linux    |  Windows  |
		   +------------+-----------+-------------+-----------+
		   | Spurious   | ENOTCONN  | EWOULDBLOCK | ENOTCONN  |
		   | Failed     | ENOTCONN  | (cause)     | ENOTCONN  |
		   | Successful | (success) | (success)   | (success) |
		   +------------+-----------+-------------+-----------+
		*/
		if(send(c->socket, NULL, 0, 0) != 0) {
			if(sockwouldblock(sockerrno)) {
				return;
			}

			int socket_error;

			if(!socknotconn(sockerrno)) {
				socket_error = sockerrno;
			} else {
				socklen_t len = sizeof(socket_error);
				getsockopt(c->socket, SOL_SOCKET, SO_ERROR, (void *)&socket_error, &len);
			}

			if(socket_error) {
				logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Error while connecting to %s (%s): %s", c->name, c->hostname, sockstrerror(socket_error));
				terminate_connection(c, false);
			}

			return;
		}

		c->status.connecting = false;
		finish_connecting(c);
	}

	if(flags & IO_WRITE) {
		handle_meta_write(c);
	} else {
		handle_meta_connection_data(c);
	}
}

/* The next address to dial of those that a name gave after the round had passed it, NULL if there
   is none: of the family that is dialled now, or, at the end of the round, of any family, in the
   order of PathOrder. Never one of a family PathOrder does not name, nor one this round tried. */
static const sockaddr_t *next_late_address(const outgoing_t *outgoing) {
	const node_t *n = outgoing->node;
	int family = outgoing->late_only ? AF_UNSPEC : path_dial_family(n);
	const sockaddr_t *best = NULL;

	for(int i = 0; i < outgoing->late.count; i++) {
		const sockaddr_t *sa = &outgoing->late.address[i];

		if(!path_meta_allowed(n, sa->sa.sa_family) || (family != AF_UNSPEC && sa->sa.sa_family != family) || in_list(&outgoing->tried, sa)) {
			continue;
		}

		if(!best || path_dial_rank(n, sa->sa.sa_family) < path_dial_rank(n, best->sa.sa_family)) {
			best = sa;
		}
	}

	return best;
}

static bool network_proxy(void) {
	return proxytype != PROXY_NONE && proxytype != PROXY_EXEC;
}

/* Go on with a round that waited */
static void go_on(outgoing_t *outgoing) {
	if(outgoing->node->connection) {
		setup_outgoing_connection(outgoing, true);      /* the peer connected to us meanwhile */
	} else {
		timeout_del(&outgoing->ev);
		do_outgoing_connection(outgoing);
	}
}

static void names_wait_handler(void *data) {
	outgoing_t *outgoing = data;

	/* If something stopped the main loop, a script for example, the answer may have been there for long */
	lookup_read_answers();

	if(outgoing->ev.cb && outgoing->wait == WAIT_NAMES) {
		go_on(outgoing);
	}
}

/* Interrupt the round until then, or until there is an answer. False if that moment is over. */
static bool wait_for_names(outgoing_t *outgoing, const struct timeval *until) {
	if(!timercmp(&now, until, <)) {
		return false;
	}

	struct timeval left;

	timersub(until, &now, &left);

	if(timercmp(&left, &NAME_PATIENCE, >)) {
		left = NAME_PATIENCE;           /* the clock was set back */
	}

	timeout_add(&outgoing->ev, names_wait_handler, outgoing, &left);
	outgoing->wait = WAIT_NAMES;
	return true;
}

/* In the order in which get_recent_address() returns them: from the last to the first */
static void add_late_addresses(outgoing_t *outgoing, const struct addrinfo *ai) {
	if(ai) {
		add_late_addresses(outgoing, ai->ai_next);
		add_to_list(&outgoing->late, (const sockaddr_t *)ai->ai_addr);
	}
}

/* There is an answer to a question about a name (lookup.c). It goes to whoever can use it now. */
void name_answered(const char *address, const char *service, int socktype, const struct addrinfo *ai, bool first) {
	if(socktype == SOCK_DGRAM) {
		udp_pin_answered();
		return;
	}

	path_order_name_answered();

	bool proxy = network_proxy() && !strcmp(address, proxyhost) && !strcmp(service, proxyport);

	for list_each(outgoing_t, outgoing, &outgoing_list) {
		bool named = node_has_address_line(outgoing->node, address, service);

		if(!named && !proxy) {
			continue;
		}

		if(named && !outgoing->node->connection) {
			add_late_addresses(outgoing, ai);
		}

		if(!outgoing->ev.cb) {
			continue;       /* dialling, so the end of the round finds them; or connected */
		}

		if(outgoing->wait == WAIT_NAMES) {
			go_on(outgoing);
			continue;
		}

		/* The round has failed. Do not wait for the next one to dial what we know only now. But with
		   TCPHolePunch the peer may be punching: a plain dial from our listen port would be in the way.
		   And after crossing dials the wait has its reason, nothing may cut it short. */
		if(outgoing->wait != WAIT_ROUND || tcp_holepunch || outgoing->node->connection) {
			continue;
		}

		if(proxy && first) {
			/* Without its proxy the round could not dial anything */
			timeout_set(&outgoing->ev, &(struct timeval) {
				0, 0
			});
			continue;
		}

		outgoing->late_only = true;

		if(next_late_address(outgoing)) {
			timeout_del(&outgoing->ev);
			do_outgoing_connection(outgoing);
		}
	}
}

bool do_outgoing_connection(outgoing_t *outgoing) {
	/* One connection, at one address: neighbour_link.c decides about the next */
	if(outgoing->neighbour) {
		neighbour_link_gone(outgoing);
		return false;
	}

	address_cache_t *cache = outgoing->node->address_cache;
	const sockaddr_t *sa;
	struct addrinfo *proxyai = NULL;
	connection_t *c;
	bool listen_port;
	int result;

begin:

	if(network_proxy() && !proxyai) {
		proxyai = lookup_name(proxyhost, proxyport, SOCK_STREAM, !outgoing->proxy_asked);
		outgoing->proxy_asked = true;
		struct timeval until;

		if(!proxyai && lookup_is_open(proxyhost, proxyport, SOCK_STREAM, &until)) {
			timeradd(&until, &NAME_PATIENCE, &until);

			if(wait_for_names(outgoing, &until)) {
				return false;
			}
		}
	}

	sa = get_recent_address(cache);

	if(!sa && !cache->done && wait_for_names(outgoing, &cache->pause_end)) {
		lookup_free(proxyai);
		return false;
	}

	if(!sa) {
		sa = next_late_address(outgoing);
	}

	if(!sa && !outgoing->late_only) {
		/* The round does not fail, nor go on to the next family, while a name it asked may still be
		   answered in a moment. A name server that does not answer costs it a second. */
		struct timeval until;

		if(node_names_open(outgoing->node, &until)) {
			timeradd(&until, &NAME_PATIENCE, &until);

			if(wait_for_names(outgoing, &until)) {
				lookup_free(proxyai);
				return false;
			}
		}

		/* PathOrder: every address of this family failed, dial the next family of the order */
		if(path_dial_next(outgoing->node)) {
			reset_address_cache(cache);
			cache->dont_ask = true;
		} else {
			outgoing->late_only = true;
		}

		goto begin;
	}

	if(!sa) {
		lookup_free(proxyai);

		if(outgoing->failed) {
			/* These were late addresses of a round that had failed before: the next one starts when it should */
			struct timeval left = {0, 0};

			if(timercmp(&now, &outgoing->next_round, <)) {
				timersub(&outgoing->next_round, &now, &left);
			}

			timeout_add(&outgoing->ev, retry_outgoing_handler, outgoing, &left);
			outgoing->wait = WAIT_ROUND;
			return false;
		}

		logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not set up a meta connection to %s", outgoing->node->name);

		/* Every address failed; a NAT in front of it may drop our SYNs.
		   Ask it to dial us back while we dial it (TCPHolePunch). */
		if(tcp_holepunch) {
			send_punch_request(outgoing->node);
		}

		retry_outgoing(outgoing);
		return false;
	}

	/* PathOrder: never dial a family its list does not name (the cache and the edges can hold any) */
	if(!path_meta_allowed(outgoing->node, sa->sa.sa_family)) {
		char *hostname = sockaddr2hostname(sa);
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Not dialling %s at %s: PathOrder names no entry of its address family", outgoing->node->name, hostname);
		free(hostname);
		goto begin;
	}

	/* PathOrder stage 2: the families in the list's order, one at a time */
	int dial_family = path_dial_family(outgoing->node);

	if(!outgoing->late_only && dial_family != AF_UNSPEC && sa->sa.sa_family != dial_family) {
		char *hostname = sockaddr2hostname(sa);
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Not dialling %s at %s yet: PathOrder dials the other address family first", outgoing->node->name, hostname);
		free(hostname);
		goto begin;
	}

	add_to_list(&outgoing->tried, sa);
	net_change_dialling(outgoing);
	listen_port = tcp_holepunch && !proxytype;

dial:
	c = new_connection();
	c->outgoing = outgoing;
	c->status.dialled = true;
	c->proxytype = proxytype;
	memcpy(&c->address, sa, SALEN(sa->sa));
	c->hostname = sockaddr2hostname(&c->address);

	logger(DEBUG_CONNECTIONS, LOG_INFO, "Trying to connect to %s (%s)", outgoing->node->name, c->hostname);

	if(!proxytype) {
		c->socket = socket(c->address.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);
		configure_tcp(c);
	} else if(proxytype == PROXY_EXEC) {
		do_outgoing_pipe(c, proxyhost);
	} else {
		if(!proxyai) {
			free_connection(c);
			goto begin;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Using proxy at %s port %s", proxyhost, proxyport);
		c->socket = socket(proxyai->ai_family, SOCK_STREAM, IPPROTO_TCP);
		configure_tcp(c);
	}

	if(c->socket == -1) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Creating socket for %s failed: %s", c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		goto begin;
	}

#ifdef FD_CLOEXEC
	fcntl(c->socket, F_SETFD, FD_CLOEXEC);
#endif

	if(proxytype != PROXY_EXEC) {
#if defined(IPV6_V6ONLY)
		int option = 1;

		if(c->address.sa.sa_family == AF_INET6) {
			setsockopt(c->socket, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
		}

#endif

		bind_to_interface(c->socket);

		if(!bind_to_address(c, listen_port) && listen_port) {
			bind_to_address(c, false);
		}
	}

	/* Connect */

	if(!proxytype) {
		result = connect(c->socket, &c->address.sa, SALEN(c->address.sa));
	} else if(proxytype == PROXY_EXEC) {
		result = 0;
	} else {
		if(!proxyai) {
			abort();
		}

		result = connect(c->socket, proxyai->ai_addr, proxyai->ai_addrlen);
	}

	if(result == -1 && !sockinprogress(sockerrno)) {
#ifdef HAVE_TCP_HOLEPUNCH

		/* Our listen port already has a connection to this address, or one in TIME_WAIT
		   after a recent close: the kernel refuses the same four-tuple. Dial from any port. */
		if(listen_port && (sockerrno == EADDRNOTAVAIL || sockerrno == EADDRINUSE)) {
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Could not connect to %s (%s) from our listen port: %s, trying another port", outgoing->node->name, c->hostname, sockstrerror(sockerrno));
			free_connection(c);
			listen_port = false;
			goto dial;
		}

#endif
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not connect to %s (%s): %s", outgoing->node->name, c->hostname, sockstrerror(sockerrno));
		free_connection(c);

		goto begin;
	}

	/* Now that there is a working socket, fill in the rest and register this connection. */

	c->last_ping_time = time(NULL);
	c->status.connecting = true;
	c->name = xstrdup(outgoing->node->name);
	c->outmaclength = myself->connection->outmaclength;
	c->last_ping_time = now.tv_sec;

	connection_add(c);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ | IO_WRITE);

	lookup_free(proxyai);
	return true;
}

/* Dial n at sa from the port we listen on, for a TCP hole punch (see tcp_holepunch.c);
   from that port on the address local, if given (an IPv6 candidate we offered, so that
   both ends dial the same address pair). Unlike do_outgoing_connection(), there is no
   outgoing_t and no other address to fall back to: the punch schedule decides what next. */
static bool bind_to_local(connection_t *c, const sockaddr_t *local) {
	sockaddr_t sa = *local;
	sockaddr_setport(&sa, myport.tcp);
#ifdef HAVE_TCP_HOLEPUNCH
	int option = 1;
	setsockopt(c->socket, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
	setsockopt(c->socket, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
#endif

	if(bind(c->socket, &sa.sa, SALEN(sa.sa))) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "Can't bind outgoing socket to %s: %s", c->hostname, sockstrerror(sockerrno));
		return false;
	}

	return true;
}

bool do_punch_connection(node_t *n, const sockaddr_t *sa, const sockaddr_t *local) {
	/* PathOrder: no punch in a family its list does not name */
	if(!path_meta_allowed(n, sa->sa.sa_family)) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: not dialling %s in an address family PathOrder does not name", n->name);
		return false;
	}

	connection_t *c = new_connection();
	memcpy(&c->address, sa, SALEN(sa->sa));
	c->hostname = sockaddr2hostname(&c->address);
	c->socket = socket(c->address.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

	if(c->socket == -1) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Creating socket for %s failed: %s", c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		return false;
	}

	configure_tcp(c);

#ifdef FD_CLOEXEC
	fcntl(c->socket, F_SETFD, FD_CLOEXEC);
#endif

#if defined(IPV6_V6ONLY)
	int option = 1;

	if(c->address.sa.sa_family == AF_INET6) {
		setsockopt(c->socket, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#endif

	/* From any other port, the peer's NAT has no reason to let our SYN in */
	if(!bind_to_interface(c->socket) || !(local ? bind_to_local(c, local) : bind_to_address(c, true))) {
		free_connection(c);
		return false;
	}

	if(local) {
		sockaddr_t from_sa = *local;
		sockaddr_setport(&from_sa, myport.tcp);
		char *from = sockaddr2hostname(&from_sa);
		logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: dialling %s (%s) from %s", n->name, c->hostname, from);
		free(from);
	} else {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: dialling %s (%s) from our listen port", n->name, c->hostname);
	}

	if(connect(c->socket, &c->address.sa, SALEN(c->address.sa)) == -1 && !sockinprogress(sockerrno)) {
		/* EADDRNOTAVAIL here usually means its SYN won the race and is already a connection */
		logger(DEBUG_CONNECTIONS, LOG_INFO, "TCP hole punch: could not dial %s (%s): %s", n->name, c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		return false;
	}

	c->status.connecting = true;
	c->status.punch = true;
	c->status.punch_dialled = true;
	c->name = xstrdup(n->name);
	c->outmaclength = myself->connection->outmaclength;
	c->last_ping_time = now.tv_sec;

	connection_add(c);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ | IO_WRITE);

	return true;
}

/* PathOrder stage 2: dial n at sa while a meta connection we dialled is up in a later family
   of its list (or may be dead: net_change.c). This one shares that connection's outgoing_t, so the handshake runs as for
   any dial of ours; once it is up, ack_h() closes the old connection. If it fails, nothing
   else happens (terminate_connection() does not retry while the old one is up). */
static connection_t *dial_at(outgoing_t *outgoing, const sockaddr_t *sa, bool path_dial) {
	node_t *n = outgoing->node;
	connection_t *c = new_connection();
	memcpy(&c->address, sa, SALEN(sa->sa));
	c->hostname = sockaddr2hostname(&c->address);
	c->socket = socket(c->address.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

	if(c->socket == -1) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Creating socket for %s failed: %s", c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		return NULL;
	}

	configure_tcp(c);

#ifdef FD_CLOEXEC
	fcntl(c->socket, F_SETFD, FD_CLOEXEC);
#endif

#if defined(IPV6_V6ONLY)
	int option = 1;

	if(c->address.sa.sa_family == AF_INET6) {
		setsockopt(c->socket, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#endif

	bind_to_interface(c->socket);
	bind_to_address(c, false);

	if(connect(c->socket, &c->address.sa, SALEN(c->address.sa)) == -1 && !sockinprogress(sockerrno)) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Could not dial %s (%s): %s", n->name, c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		return NULL;
	}

	c->status.connecting = true;
	c->status.path_dial = path_dial;
	c->status.dialled = true;
	c->outgoing = outgoing;
	c->name = xstrdup(n->name);
	c->outmaclength = myself->connection->outmaclength;
	c->last_ping_time = now.tv_sec;

	connection_add(c);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ | IO_WRITE);

	return c;
}

connection_t *do_path_dial(node_t *n, const sockaddr_t *sa) {
	return dial_at(n->connection->outgoing, sa, true);
}

connection_t *do_neighbour_dial(outgoing_t *outgoing, const sockaddr_t *sa) {
	return dial_at(outgoing, sa, false);
}

/* Start a round of dials */
void setup_outgoing_connection(outgoing_t *outgoing, bool verbose) {
	(void)verbose;
	timeout_del(&outgoing->ev);
	outgoing->tried.count = 0;
	outgoing->late.count = 0;
	outgoing->late_only = false;
	outgoing->failed = false;
	outgoing->proxy_asked = false;

	node_t *n = outgoing->node;

	if(!n->address_cache) {
		n->address_cache = open_address_cache(n);
	}

	/* After a round that failed this starts with the Address lines, unless the cache was reset */
	n->address_cache->done = false;
	n->address_cache->dont_ask = false;
	n->address_cache->may_pause = true;

	if(n->connection) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Already connected to %s", n->name);

		/* The connection we have may be one the peer dialled: let it carry this outgoing,
		   so that losing it dials again (as for a connection we made). Without that, this
		   outgoing would have no connection and no timer, and never dial again. */
		if(!n->connection->outgoing) {
			n->connection->outgoing = outgoing;
		} else if(n->connection->outgoing != outgoing) {
			retry_outgoing(outgoing);   /* a second outgoing for the node: keep it alive */
		}
	} else {
		do_outgoing_connection(outgoing);
	}
}

static bool check_tarpit(const sockaddr_t *sa, int fd) {
	// Check if we get many connections from the same host

	static sockaddr_t prev_sa;

	if(!sockaddrcmp_noport(sa, &prev_sa)) {
		static time_t samehost_burst;
		static time_t samehost_burst_time;

		if(now.tv_sec - samehost_burst_time > samehost_burst) {
			samehost_burst = 0;
		} else {
			samehost_burst -= now.tv_sec - samehost_burst_time;
		}

		samehost_burst_time = now.tv_sec;
		samehost_burst++;

		if(samehost_burst > max_connection_burst) {
			tarpit(fd);
			return true;
		}
	}

	prev_sa = *sa;

	// Check if we get many connections from different hosts

	static time_t connection_burst;
	static time_t connection_burst_time;

	if(now.tv_sec - connection_burst_time > connection_burst) {
		connection_burst = 0;
	} else {
		connection_burst -= now.tv_sec - connection_burst_time;
	}

	connection_burst_time = now.tv_sec;
	connection_burst++;

	if(connection_burst >= max_connection_burst) {
		connection_burst = max_connection_burst;
		tarpit(fd);
		return true;
	}

	return false;
}

/*
  accept a new tcp connect and create a
  new connection
*/
void handle_new_meta_connection(void *data, int flags) {
	(void)flags;
	listen_socket_t *l = data;
	connection_t *c;
	sockaddr_t sa;
	int fd;
	socklen_t len = sizeof(sa);

	fd = accept(l->tcp.fd, &sa.sa, &len);

	if(fd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Accepting a new connection failed: %s", sockstrerror(sockerrno));
		return;
	}

	sockaddrunmap(&sa);

	if(!is_local_connection(&sa) && check_tarpit(&sa, fd)) {
		return;
	}

	// Accept the new connection

	c = new_connection();
	c->name = xstrdup("<unknown>");
	c->outmaclength = myself->connection->outmaclength;

	c->address = sa;
	c->hostname = sockaddr2hostname(&sa);
	c->socket = fd;
	c->last_ping_time = now.tv_sec;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection from %s", c->hostname);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ);

	configure_tcp(c);

	connection_add(c);

	c->allow_request = ID;
}

#ifndef HAVE_WINDOWS
/*
  accept a new UNIX socket connection
*/
void handle_new_unix_connection(void *data, int flags) {
	(void)flags;
	io_t *io = data;
	connection_t *c;
	sockaddr_t sa;
	int fd;
	socklen_t len = sizeof(sa);

	fd = accept(io->fd, &sa.sa, &len);

	if(fd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Accepting a new connection failed: %s", sockstrerror(sockerrno));
		return;
	}

	sockaddrunmap(&sa);

	c = new_connection();
	c->name = xstrdup("<control>");
	c->address = sa;
	c->hostname = xstrdup("localhost port unix");
	c->socket = fd;
	c->last_ping_time = now.tv_sec;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection from %s", c->hostname);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ);

	connection_add(c);

	c->allow_request = ID;
}
#endif

void try_outgoing_connections(void) {
	/* If there is no outgoing list yet, create one. Otherwise, mark all outgoings as deleted. */

	for list_each(outgoing_t, outgoing, &outgoing_list) {
		outgoing->timeout = outgoing->neighbour ? 0 : -1;
	}

	/* Make sure there is one outgoing_t in the list for each ConnectTo. */

	for(config_t *cfg = lookup_config(&config_tree, "ConnectTo"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		char *name;
		get_config_string(cfg, &name);

		if(!check_id(name)) {
			logger(DEBUG_ALWAYS, LOG_ERR,
			       "Invalid name for outgoing connection in %s line %d",
			       cfg->file, cfg->line);
			free(name);
			continue;
		}

		if(!strcmp(name, myself->name)) {
			free(name);
			continue;
		}

		bool found = false;

		for list_each(outgoing_t, outgoing, &outgoing_list) {
			if(!strcmp(outgoing->node->name, name)) {
				found = true;
				outgoing->timeout = 0;
				outgoing->connect_to = true;    /* an AutoConnect one a ConnectTo now names too */
				outgoing->neighbour = false;
				break;
			}
		}

		if(!found) {
			outgoing_t *outgoing = xzalloc(sizeof(*outgoing));
			outgoing->connect_to = true;
			node_t *n = lookup_node(name);

			if(!n) {
				n = new_node(name);
				node_add(n);
			}

			outgoing->node = n;
			list_insert_tail(&outgoing_list, outgoing);
			setup_outgoing_connection(outgoing, true);
		}

		free(name);
	}

	/* Terminate any connections whose outgoing_t is to be deleted. */

	for list_each(connection_t, c, &connection_list) {
		if(c->outgoing && c->outgoing->timeout == -1) {
			c->outgoing = NULL;
			logger(DEBUG_CONNECTIONS, LOG_INFO, "No more outgoing connection to %s", c->name);
			terminate_connection(c, c->edge);
		}
	}

	/* Delete outgoing_ts for which there is no ConnectTo. */

	for list_each(outgoing_t, outgoing, &outgoing_list)
		if(outgoing->timeout == -1) {
			list_delete_node(&outgoing_list, node);
		}
}
