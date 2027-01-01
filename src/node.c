/*
    node.c -- node tree management
    Copyright (C) 2001-2013 Guus Sliepen <guus@tinc-vpn.org>,
                  2001-2005 Ivo Timmermans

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
#include "connection.h"
#include "control_common.h"
#include "logger.h"
#include "loss.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "path_order.h"
#include "random.h"
#include "splay_tree.h"
#include "utils.h"
#include "xalloc.h"

#include "ed25519/sha512.h"

node_t *myself;

static int node_compare(const node_t *a, const node_t *b) {
	return strcmp(a->name, b->name);
}

static int node_id_compare(const node_t *a, const node_t *b) {
	return memcmp(&a->id, &b->id, sizeof(node_id_t));
}

static int node_udp_compare(const node_t *a, const node_t *b) {
	int result = sockaddrcmp(&a->address, &b->address);

	if(result) {
		return result;
	}

	return (a->name && b->name) ? strcmp(a->name, b->name) : 0;
}

splay_tree_t node_tree = {
	.compare = (splay_compare_t) node_compare,
	.delete = (splay_action_t) free_node,
};

static splay_tree_t node_id_tree = {
	.compare = (splay_compare_t) node_id_compare,
};

static splay_tree_t node_udp_tree = {
	.compare = (splay_compare_t) node_udp_compare,
};

void exit_nodes(void) {
	splay_empty_tree(&node_udp_tree);
	splay_empty_tree(&node_id_tree);
	splay_empty_tree(&node_tree);
}

node_t *new_node(const char *name) {
	node_t *n = xzalloc(sizeof(*n));

	if(replaywin) {
		n->late = xzalloc(replaywin);
	}

	init_subnet_tree(&n->subnet_tree);
	init_edge_tree(&n->edge_tree);

	n->mtu = MTU;
	n->maxmtu = MTU;
	n->udp_ping_rtt = -1;
	n->name = xstrdup(name);

	return n;
}

void free_node(node_t *n) {
	if(!n) {
		return;
	}

	splay_empty_tree(&n->subnet_tree);
	splay_empty_tree(&n->edge_tree);

	sockaddrfree(&n->address);

#ifndef DISABLE_LEGACY
	cipher_free(n->incipher);
	digest_free(n->indigest);
	cipher_free(n->outcipher);
	digest_free(n->outdigest);
#endif

	ecdsa_free(n->ecdsa);
	sptps_stop(&n->sptps);

	timeout_del(&n->udp_ping_timeout);
	timeout_del(&n->punch_timer);
	timeout_del(&n->moved.timer);
	timeout_del(&n->udp_moved_timer);

	free(n->hostname);
	free(n->name);
	free(n->late);

	if(n->address_cache) {
		close_address_cache(n->address_cache);
	}

	free(n);
}

void node_add(node_t *n) {
	unsigned char buf[64];
	sha512(n->name, strlen(n->name), buf);
	memcpy(&n->id, buf, sizeof(n->id));

	splay_insert(&node_tree, n);
	splay_insert(&node_id_tree, n);
}

void node_del(node_t *n) {
	splay_delete(&node_udp_tree, n);

	for splay_each(subnet_t, s, &n->subnet_tree) {
		subnet_del(n, s);
	}

	for splay_each(edge_t, e, &n->edge_tree) {
		edge_del(e);
	}

	splay_delete(&node_id_tree, n);

	/* It is freed now: our data for others went over it, perhaps */
	for splay_each(node_t, other, &node_tree) {
		loss_pair_forget(other, n);
		relay_forget(other, n);
	}

	splay_delete(&node_tree, n);
}

node_t *lookup_node(char *name) {
	node_t n = {0};

	n.name = name;

	return splay_search(&node_tree, &n);
}

node_t *lookup_node_id(const node_id_t *id) {
	node_t n = {.id = *id};
	return splay_search(&node_id_tree, &n);
}

node_t *lookup_node_udp(const sockaddr_t *sa) {
	node_t tmp = {.address = *sa};
	return splay_search(&node_udp_tree, &tmp);
}

/* Several nodes can have the same UDP address: two behind one NAT, of which one never sent us a UDP packet, so that we
   only guess its port. lookup_node_udp() then finds any of them. This finds the node with this id, and only if we know
   that it has this address: an id alone proves nothing, anybody can write one into a packet. */
node_t *lookup_node_udp_id(const sockaddr_t *sa, const node_id_t *id) {
	node_t *n = lookup_node_id(id);
	return n && n->status.udp_confirmed && !sockaddrcmp(sa, &n->address) ? n : NULL;
}

/* n answers us by UDP at sa, as far as we know now */
static bool udp_answers_at(const node_t *n, const sockaddr_t *sa) {
	return (n->status.udp_confirmed && !sockaddrcmp(sa, &n->address)) || path_udp_up_at(n, sa);
}

/* The other node that answers us by UDP at sa, where we only guess n to be, or NULL. Two nodes behind one router that
   listen on the same port look alike from outside, and the port is one node's. A direct packet does not say who it is
   for: that node would take n's for its own, fail to decrypt it, and give up a good session with us for it. */
const node_t *udp_address_taken(const node_t *n, const sockaddr_t *sa) {
	if(udp_answers_at(n, sa)) {
		return NULL;
	}

	for splay_each(node_t, other, &node_tree) {
		if(other != n && other != myself && other->status.reachable && udp_answers_at(other, sa)) {
			return other;
		}
	}

	return NULL;
}

void set_node_udp_pin(node_t *n, const sockaddr_t *pin, bool fixed_port) {
	if(n == myself) {
		if(pin) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring UDPAddress in the host configuration of myself");
		}

		return;
	}

	if(!pin) {
		if(!n->status.udp_pinned) {
			return;
		}

		memset(&n->udp_pin, 0, sizeof(n->udp_pin));
		n->udp_pin_port = false;
		n->status.udp_pinned = false;
		logger(DEBUG_CONNECTIONS, LOG_INFO, "UDP address of %s is no longer pinned", n->name);

		/* Go back to the address the graph found for it */
		if(n->status.reachable && n->prevedge) {
			update_node_udp_from(n, &n->prevedge->address, KNOB_UDP_PULL, "an edge");
		}

		return;
	}

	if(n->status.udp_pinned && n->udp_pin_port == fixed_port && !sockaddrcmp(&n->udp_pin, pin)) {
		return;
	}

	n->udp_pin = *pin;
	n->udp_pin_port = fixed_port;
	n->status.udp_pinned = true;

	char *address, *port;
	sockaddr2str(pin, &address, &port);
	logger(DEBUG_CONNECTIONS, LOG_INFO, "UDP address of %s pinned to %s port %s", n->name, address, fixed_port ? port : "as learned");
	free(address);
	free(port);

	if(n->status.reachable && (fixed_port || n->address.sa.sa_family != AF_UNSPEC)) {
		sockaddr_t current = fixed_port ? *pin : n->address;
		update_node_udp(n, &current);
	}
}

/* Map an address learned for a node with a pinned UDP address to the address we must use.
   If only the host is pinned, the port of the learned address is used. */
static bool map_udp_pin(const node_t *n, const sockaddr_t *sa, sockaddr_t *result) {
	*result = n->udp_pin;

	if(n->udp_pin_port) {
		return true;
	}

	char *port;
	sockaddr2str(sa, NULL, &port);
	bool valid = atoi(port) > 0;

	if(valid) {
		sockaddr_setport(result, port);
	}

	free(port);
	return valid;
}

void update_node_udp(node_t *n, const sockaddr_t *sa) {
	if(n == myself) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Trying to update UDP address of myself!");
		return;
	}

	sockaddr_t pinned;

	if(sa && n->status.udp_pinned) {
		if(!map_udp_pin(n, sa, &pinned)) {
			return;
		}

		sa = &pinned;

		/* Keep the UDP state if the address does not change */
		if(!sockaddrcmp(sa, &n->address)) {
			return;
		}
	}

	splay_delete(&node_udp_tree, n);

	if(sa) {
		node_t *other = lookup_node_udp(sa);

		if(other && (n->status.udp_pinned || other->status.udp_pinned)) {
			char *hostname = sockaddr2hostname(sa);
			logger(DEBUG_ALWAYS, LOG_WARNING, "UDP address %s of %s is also the UDP address of %s, packets from both may be mixed up", hostname, n->name, other->name);
			free(hostname);
		}

		n->address = *sa;
		n->sock = path_udp_sock(n, sa);

		splay_insert(&node_udp_tree, n);
		free(n->hostname);
		n->hostname = sockaddr2hostname(&n->address);
		logger(DEBUG_PROTOCOL, LOG_DEBUG, "UDP address of %s set to %s%s", n->name, n->hostname, n->status.udp_pinned ? " (pinned)" : "");
	}

	/* invalidate UDP information - note that this is a security feature as well to make sure
	   we can't be tricked into flooding any random address with UDP packets */
	n->status.udp_confirmed = false;
	n->maxrecentlen = 0;
	n->mtuprobes = 0;
	n->mtu_forget_due = false;
	n->mtu_before = 0;
	n->minmtu = 0;
	n->maxmtu = MTU;
	n->udp_moved = false;
}

STATIC_ASSERT(LINE_MARK >= LOSS_END, "the mark and the loss count need bytes of their own");
STATIC_ASSERT(LINE_MARK + sizeof(((node_t *)0)->line_mark) <= MIN_PROBE_SIZE, "the mark is in every answer");

/* The end of a probe's first MIN_PROBE_SIZE bytes is random, and every tinc sends it back with its answer. When the line
   to n may be another one than before, our questions carry a mark there, a new one each time. */
void new_line_mark(node_t *n) {
	randomize(n->line_mark, sizeof(n->line_mark));
	n->line_mark[3] &= ~QUICK_QUESTION;
	n->line_marked = true;
	n->line_answered = 0;
}

void mark_question(const node_t *n, uint8_t *probe) {
	if(n->line_marked) {
		memcpy(probe + LINE_MARK, n->line_mark, sizeof(n->line_mark));
	}
}

/* Does this answer tell something about the line we have now? Not if we asked on the one before, and not if we did not ask
   at all: the others also tell us by themselves the size of the biggest packet they got from us, on whatever line.
   A while after the first answer that does, nothing from before can be on its way any more: then all of them count again. */
bool answer_is_of_this_line(node_t *n, const uint8_t *answer, size_t len) {
	if(!n->line_marked) {
		return true;
	}

	if(len >= LINE_MARK + sizeof(n->line_mark) && !memcmp(answer + LINE_MARK, n->line_mark, 3)
	                && (answer[LINE_MARK + 3] & ~QUICK_QUESTION) == n->line_mark[3]) {
		if(!n->line_answered) {
			n->line_answered = now.tv_sec;
		}

		return true;
	}

	if(n->line_answered && now.tv_sec - n->line_answered >= LINE_MARK_TIME) {
		n->line_marked = false;
	}

	return !n->line_marked;
}

/* Our own line has changed, and with it how big a packet to n may be. n has the address it had, so update_node_udp() does
   not see it, and we would go on with a size that the new line may swallow until the next check, up to PingInterval
   later. From now on only answers to new questions count; net_change.c says when the size itself is forgotten. */
void forget_node_mtu_soon(node_t *n) {
	new_line_mark(n);
	n->mtu_forgotten = now;
	n->mtu_forget_due = true;
	n->mtu_asked = 0;

	/* A second change before the size was found again: still the size from before the first one */
	if(n->minmtu > MINMTU) {
		n->mtu_before = n->minmtu;
	}
}

/* Until the size is found again, big packets go by TCP. Small ones stay with UDP: the TCP connection may be the one that
   has just lost its line. */
void forget_node_mtu(node_t *n) {
	n->mtu_forget_due = false;
	n->mtuprobes = 0;
	n->minmtu = MIN(n->minmtu, MINMTU);
	n->maxmtu = MTU;
}

/* Does the new line take packets of the size we had? Ask while the size is still there, or was forgotten just now: the size
   to ask for, or 0 if there is none or we have asked often enough. One question can get lost, more than a few are a flood. */
length_t node_mtu_to_ask(node_t *n) {
	if(!n->mtu_before || n->mtu_asked >= MTU_QUESTIONS) {
		return 0;
	}

	n->mtu_asked++;
	return n->mtu_before;
}

/* An answer to a question of ours on the line we have now: packets of this size get there. If it is the size we had, there
   is nothing to forget any more, and nothing to ask. */
bool keep_node_mtu(node_t *n, const uint8_t *answer, size_t mtu) {
	if(!n->mtu_before || !answer[LOSS_MARK] || mtu < n->mtu_before) {
		return false;
	}

	n->mtu_before = 0;
	n->mtu_forget_due = false;
	return true;
}

/* The others need a moment to learn where we are now. For the first second after forget_node_mtu_soon() we do not ask for
   the size. No product here: tv_sec has 32 bits on some systems. */
bool node_mtu_just_forgotten(const node_t *n) {
	struct timeval since;
	timersub(&now, &n->mtu_forgotten, &since);
	return since.tv_sec == 0;
}

/* May this answer tell how big a packet to n may be? The others also tell us by themselves the size of the biggest one
   they got from us, whenever they next send us something: that can be long after our line has changed. Once we have
   forgotten a size, that can only confirm the one we have found since, not end the search for it, nor raise it.
   Every question of ours has something at LOSS_MARK, and so has its answer, also from a tinc that does not know what it
   means. What nobody asked for has 0 there. */
bool answer_tells_mtu(const node_t *n, const uint8_t *answer, size_t mtu) {
	return answer[LOSS_MARK] || !timerisset(&n->mtu_forgotten) || (n->mtuprobes < 0 && mtu <= n->maxmtu);
}

static const char *data_suite_name(const node_t *n) {
	if(!n->status.sptps || !n->status.validkey) {
		return "-";
	}

	return sptps_cipher_suite_name(n->sptps.cipher_suite);
}

static const char *meta_suite_name(const node_t *n) {
	const connection_t *c = n->connection;

	if(!c || !c->sptps.instate || !c->sptps.outstate) {
		return "-";
	}

	return sptps_cipher_suite_name(c->sptps.cipher_suite);
}

const char *const addr_knob_name[4] = {"UDPPull", "UDPPassive", "TCPPull", "TCPPassive"};

/* The values from tinc.conf, for nodes whose host configuration does not set them */
bool addr_knob_default[4] = {true, true, true, true};

bool node_knob(const node_t *n, addr_knob_t knob) {
	switch(n->addr_knob[knob]) {
	case KNOB_YES:
		return true;

	case KNOB_NO:
		return false;

	default:
		return addr_knob_default[knob];
	}
}

/* A packet of n itself has just moved its address. Until something is answered from there we send no data to it: the
   packet may be a genuine one that somebody else sent on. When shall we ask there? Else what we send goes on by TCP, and
   that may be the connection to where n was. The answer is in ms, 0 for at once, or -1 for not at all: one small question,
   not longer than what came (with its overhead), and never two within a second, however often the address changes.
   mtu is the size of a packet at the address before. */
int node_moved_itself(node_t *n, const sockaddr_t *before, length_t mtu, size_t came) {
	if(n->status.udp_pinned || !udp_discovery) {
		return -1;
	}

	n->udp_moved = true;
	n->udp_moved_at = now;
	n->udp_moved_mtu = mtu;
	randomize(n->udp_moved_mark, sizeof(n->udp_moved_mark));
	n->udp_moved_mark[3] &= ~QUICK_QUESTION;

	if(before->sa.sa_family == AF_INET || before->sa.sa_family == AF_INET6) {
		n->udp_before = *before;
	} else {
		memset(&n->udp_before, 0, sizeof(n->udp_before));       /* any other has pointers of its own */
	}

	if(came < MIN_PROBE_SIZE + SPTPS_DATAGRAM_OVERHEAD) {
		return -1;
	}

	struct timeval passed;
	timersub(&now, &n->udp_moved_asked, &passed);

	if(timerisset(&n->udp_moved_asked) && passed.tv_sec < 1) {
		return 1000 - (int)(passed.tv_usec / 1000);
	}

	return 0;
}

/* A question to an address that has not answered yet: whoever wants to send it, there is one a second */
bool may_ask_where_it_moved(node_t *n) {
	struct timeval passed;
	timersub(&now, &n->udp_moved_asked, &passed);

	if(timerisset(&n->udp_moved_asked) && passed.tv_sec < 1) {
		return false;
	}

	n->udp_moved_asked = now;
	return true;
}

/* Is this the answer that proves the new address? It has to come from there, and to a question that went there: who sends
   n's packets on, but gets none of ours to it, brings us n's answers to what we asked at its other addresses. */
bool answer_is_from_where_it_moved(const node_t *n, const sockaddr_t *sa, const uint8_t *answer, size_t len) {
	return n->udp_moved && sa && !sockaddrcmp(sa, &n->address) && len >= LINE_MARK + sizeof(n->udp_moved_mark)
	       && !memcmp(answer + LINE_MARK, n->udp_moved_mark, sizeof(n->udp_moved_mark));
}

/* Did n leave this address a moment ago? An answer that still comes from there is a late one. */
bool node_was_there_before(const node_t *n, const sockaddr_t *sa) {
	return timerisset(&n->udp_moved_at) && now.tv_sec - n->udp_moved_at.tv_sec < UDP_MOVED_TIME
	       && !sockaddrcmp(sa, &n->udp_before) && sockaddrcmp(sa, &n->address);
}

/* Learn a node's UDP address from a source that a receiving knob may switch off.
   Returns true if the address was passed on to update_node_udp(). */
bool update_node_udp_from(node_t *n, const sockaddr_t *sa, addr_knob_t source, const char *what) {
	/* A pin with a port maps every address to the pin, so no source can move it */
	if(!sa || (n->status.udp_pinned && n->udp_pin_port) || node_knob(n, source)) {
		update_node_udp(n, sa);
		return true;
	}

	/* Not guarded by debug_level: "tinc log" clients may want it at any level */
	char *hostname = sockaddr2hostname(sa);
	logger(DEBUG_PROTOCOL, LOG_DEBUG, "Ignoring UDP address %s of %s from %s (%s = no)", hostname, n->name, what, addr_knob_name[source]);
	free(hostname);

	return false;
}

bool dump_nodes(connection_t *c) {
	for splay_each(node_t, n, &node_tree) {
		char id[2 * sizeof(n->id) + 1];

		for(size_t c = 0; c < sizeof(n->id); ++c) {
			snprintf(id + 2 * c, 3, "%02x", n->id.x[c]);
		}

		id[sizeof(id) - 1] = 0;
		char pathlist[96], pathuse[MAX_STRING_SIZE + 8], loss[MAX_STRING_SIZE + 256];
		path_order_status(n, pathlist, sizeof(pathlist), pathuse, sizeof(pathuse));
		loss_status(n, loss, sizeof(loss));
		send_request(c, "%d %d %s %s %s %d %d %lu %d %x %x %s %s %d %d %d %d %ld %d %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %s %s %s %s %s", CONTROL, REQ_DUMP_NODES,
		             n->name, id, n->hostname ? n->hostname : "unknown port unknown",
#ifdef DISABLE_LEGACY
		             0, 0, 0UL,
#else
		             cipher_get_nid(n->outcipher), digest_get_nid(n->outdigest), (unsigned long)digest_length(n->outdigest),
#endif
		             n->outcompression, n->options, n->status.value,
		             n->nexthop ? n->nexthop->name : "-", n->via && n->via->name ? n->via->name : "-", n->distance,
		             n->mtu, n->minmtu, n->maxmtu, (long)n->last_state_change, path_order_rtt(n, pathuse),
		             n->in_packets, n->in_bytes, n->out_packets, n->out_bytes,
		             data_suite_name(n), meta_suite_name(n), pathlist, pathuse, loss);
	}

	return send_request(c, "%d %d", CONTROL, REQ_DUMP_NODES);
}

bool dump_traffic(connection_t *c) {
	for splay_each(node_t, n, &node_tree)
		send_request(c, "%d %d %s %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64, CONTROL, REQ_DUMP_TRAFFIC,
		             n->name, n->in_packets, n->in_bytes, n->out_packets, n->out_bytes);

	return send_request(c, "%d %d", CONTROL, REQ_DUMP_TRAFFIC);
}
