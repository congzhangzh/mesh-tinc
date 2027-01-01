/*
    neighbour_link.c -- link the computers of one home when their center is gone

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
   tinc sends to a node only while the map leads to it, and only the meta connections are on the map. If all the
   computers of a home dial a center outside, and the line of that home fails, they lose each other as well, though
   they talk directly by UDP. So when a neighbour is about to fall off the map, we dial it: over TCP, at the home
   address where it answers by UDP. That connection goes when both ends have a center again.

   The first line that we send on a connection tells our name to whoever is there. A laptop that has just left home
   must not tell it to a stranger with the same address as a neighbour. So the neighbour has to answer a probe first,
   after the doubt began: nobody else can. If it has fallen off the map already, there are no keys for a probe any more.
   Then an answer from shortly before must do, if the network has not changed since.
*/

#include "system.h"

#include "connection.h"
#include "edge.h"
#include "list.h"
#include "logger.h"
#include "net.h"
#include "net_change.h"
#include "netutl.h"
#include "node.h"
#include "neighbour_link.h"
#include "path_order.h"
#include "protocol.h"
#include "proxy.h"
#include "address_cache.h"
#include "xalloc.h"

#define PING_DOUBT 2            /* seconds without an answer to a PING: PingTimeout (5) ends the connection */
#define DOUBT_END 5             /* seconds from the last look at a connection in doubt until a node behind it is lost */
#define LOST_WAIT 2             /* seconds after a connection was closed: a center that only restarts is back by then */
#define LOST_TIME 60            /* seconds in which we dial a neighbour that has fallen off the map, */
#define LOST_FRESH 60           /* and before that it answered in so many */
#define ANSWER_FRESH 2          /* seconds: a neighbour in doubt is asked every second */
#define DIAL_TIME 2             /* seconds for one dial, in one home */
#define DIAL_AGAIN 10           /* seconds between two dials of the same node */
#define SPARE_TIME 60           /* seconds that both ends have had a center before the connection goes, */
#define SPARE_MAX 960           /* twice as long each time that it is needed again within */
#define SPARE_CALM 600          /* so many seconds */

bool neighbour_link = true;

static time_t spare_time = SPARE_TIME;
static time_t last_closed;
static time_t lost_ours;                /* when a connection of ours was closed last, */
static const node_t *lost_to;           /* and to whom: only to compare, the node can be freed */
static struct timeval doubt_first;      /* the last time that one of ours was in doubt: from here */
static time_t doubt_last;               /* to here */

void neighbour_answered(node_t *n, const sockaddr_t *sa) {
	/* What n is, must be known here: all of it is forgotten when n falls off the map */
	if(is_home_address(sa) && n->status.sptps && !((myself->options | n->options) & OPTION_TCPONLY)) {
		n->neighbour.address = *sa;
		gettimeofday(&n->neighbour.answered, NULL);
	}
}

static bool doubtful(const connection_t *c) {
	return net_change_in_doubt(c) || c->silent || (c->status.pinged && now.tv_sec - c->last_ping_time >= PING_DOUBT);
}

void neighbour_connection_lost(const connection_t *c) {
	lost_ours = now.tv_sec;
	lost_to = c->node;
}

static bool standing(const connection_t *c) {
	return c->edge && c->node && c->node->connection == c && !c->status.control;
}

/* Did n fall off the map because we lost a connection? If that was the one to n itself, and we have others, n has gone. */
static bool our_loss(const node_t *n) {
	if(labs((long)(n->last_state_change - lost_ours)) > 1) {
		return false;
	}

	for list_each(connection_t, c, &connection_list) {
		if(n == lost_to && standing(c) && !doubtful(c)) {
			return false;
		}
	}

	return true;
}

static bool is_link(const connection_t *c) {
	return c->outgoing && c->outgoing->neighbour;
}

/* Without a ConnectTo we dial nobody, as the manual says */
static bool have_connect_to(void) {
	for list_each(outgoing_t, outgoing, &outgoing_list) {
		if(outgoing->connect_to) {
			return true;
		}
	}

	return false;
}

/* Which nodes does the map lead to without the connections in doubt? */
static void look_at_map(void) {
	for splay_each(node_t, n, &node_tree) {
		n->neighbour.on_map = false;
	}

	list_t *todo = list_alloc(NULL);
	myself->neighbour.on_map = true;
	list_insert_tail(todo, myself);

	for list_each(node_t, n, todo) {
		for splay_each(edge_t, e, &n->edge_tree) {
			if(!e->reverse || e->to->neighbour.on_map || (e->connection && n == myself && doubtful(e->connection))) {
				continue;
			}

			e->to->neighbour.on_map = true;
			list_insert_tail(todo, e->to);
		}

		next = node->next;      /* the list may have grown */
	}

	list_delete_list(todo);
}

static bool may_dial(const node_t *n) {
	if(n == myself || n->neighbour.never || !timerisset(&n->neighbour.answered)
	                || !node_knob(n, KNOB_TCP_PULL) || !path_meta_allowed(n, n->neighbour.address.sa.sa_family)) {
		return false;
	}

	/* A ConnectTo dials it anyway */
	for list_each(outgoing_t, outgoing, &outgoing_list) {
		if(outgoing->node == n) {
			return false;
		}
	}

	return true;
}

/* Is it surely our neighbour that is at that address now? */
static bool proven(const node_t *n) {
	const struct timeval *answered = &n->neighbour.answered;
	struct timeval changed;
	const bool told = net_change_last(&changed);

	if(told && !timercmp(answered, &changed, >)) {
		return false;
	}

	if(n->status.reachable) {
		return timercmp(answered, &n->neighbour.doubt, >) && now.tv_sec - answered->tv_sec <= ANSWER_FRESH;
	}

	/* It fell asleep, or lost its own center: then it is not ours to dial */
	if(!told || !n->neighbour.ours) {
		return false;
	}

	/* If we were in doubt before, we have asked it, and it had to answer */
	if(n->neighbour.lost - doubt_last <= DOUBT_END) {
		return timercmp(answered, &doubt_first, >);
	}

	return n->last_state_change - answered->tv_sec <= LOST_FRESH;
}

static void dial(node_t *n) {
	n->neighbour.tried = now.tv_sec;

	if(!n->address_cache) {
		n->address_cache = open_address_cache(n);
	}

	outgoing_t *outgoing = xzalloc(sizeof(*outgoing));
	outgoing->node = n;
	outgoing->neighbour = true;
	list_insert_tail(&outgoing_list, outgoing);

	if(last_closed) {
		const bool soon = now.tv_sec - last_closed < SPARE_CALM;
		spare_time = soon ? MIN(spare_time * 2, SPARE_MAX) : SPARE_TIME;
		last_closed = 0;
	}

	char *hostname = sockaddr2hostname(&n->neighbour.address);
	logger(DEBUG_ALWAYS, LOG_NOTICE, "No sure way to %s without a center: dialling it as a neighbour at %s", n->name, hostname);
	free(hostname);

	if(!do_neighbour_dial(outgoing, &n->neighbour.address)) {
		list_delete(&outgoing_list, outgoing);
	}
}

/* No connection may keep a pointer to it */
void neighbour_link_gone(outgoing_t *outgoing) {
	for list_each(connection_t, c, &connection_list) {
		if(c->outgoing == outgoing) {
			c->outgoing = NULL;
		}
	}

	list_delete(&outgoing_list, outgoing);
}

/* A center of ours that is there, and that the other end has as well */
static bool shared_center(node_t *n) {
	for list_each(connection_t, c, &connection_list) {
		if(standing(c) && c->outgoing && c->outgoing->connect_to && !doubtful(c) && lookup_edge(c->node, n)) {
			return true;
		}
	}

	return false;
}

/* Another dial can have taken the place of our connection: then nothing carries its outgoing_t any more */
static void drop_unused(void) {
	for list_each(outgoing_t, outgoing, &outgoing_list) {
		bool used = !outgoing->neighbour;

		for list_each(connection_t, c, &connection_list) {
			used |= c->outgoing == outgoing;
		}

		if(!used) {
			list_delete(&outgoing_list, outgoing);
		}
	}
}

/* Dials that nobody answers, and connections that are not needed any more. True if a dial is under way. */
static bool look_at_links(void) {
	bool dialling = false;

	for list_each(connection_t, c, &connection_list) {
		if(!is_link(c)) {
			continue;
		}

		outgoing_t *outgoing = c->outgoing;

		if(!c->edge) {
			if(now.tv_sec - outgoing->node->neighbour.tried >= DIAL_TIME) {
				terminate_connection(c, false);
				return true;    /* the list has changed: the rest in a second */
			}

			dialling = true;
			continue;
		}

		/* The other end needs that center too, else it would lose us, or everybody. If its centers are
		   others than ours, the connection stays: it costs one PING a minute. */
		if(!shared_center(c->node)) {
			outgoing->spare = 0;
			continue;
		}

		if(!outgoing->spare) {
			outgoing->spare = now.tv_sec;
		} else if(now.tv_sec - outgoing->spare >= spare_time) {
			logger(DEBUG_ALWAYS, LOG_NOTICE, "%s and we have a center again: closing the connection between us", c->name);
			neighbour_link_gone(outgoing);
			last_closed = now.tv_sec;
			terminate_connection(c, true);
			return true;
		}
	}

	return dialling;
}

void neighbour_link_tick(void) {
	drop_unused();
	const bool dialling = look_at_links();

	if(!neighbour_link || tunnelserver || proxytype || !have_connect_to()) {
		return;
	}

	look_at_map();
	bool doubt = false;
	node_t *next_one = NULL;

	for list_each(connection_t, c, &connection_list) {
		doubt |= standing(c) && doubtful(c);
	}

	if(doubt) {
		if(now.tv_sec - doubt_last > DOUBT_END) {
			gettimeofday(&doubt_first, NULL);
		}

		doubt_last = now.tv_sec;
	}

	/* The tree is in the order of the names. All take the first name that they miss, so all meet at one. */
	for splay_each(node_t, n, &node_tree) {
		neighbour_t *b = &n->neighbour;

		if(n->connection || !may_dial(n)) {
			timerclear(&b->doubt);
			continue;
		}

		/* It answers now or never */
		if(n->status.reachable && (doubt || !b->on_map)) {
			timerclear(&n->udp_ping_sent);
			try_tx(n, false);
		}

		if(b->on_map) {
			timerclear(&b->doubt);
			continue;
		}

		if(!timerisset(&b->doubt)) {
			b->doubt = now;
		}

		if(!n->status.reachable) {
			if(b->lost != n->last_state_change) {
				b->lost = n->last_state_change;
				b->ours = our_loss(n);
			}

			if(now.tv_sec - b->lost > LOST_TIME) {
				continue;
			}
		}

		/* It will dial us as well, so the lower name waits a second: two dials that cross close each other */
		const time_t since = n->status.reachable ? b->doubt.tv_sec : MAX(b->doubt.tv_sec, n->last_state_change + LOST_WAIT - 1);
		const time_t wait = strcmp(myself->name, n->name) < 0 ? 2 : 1;

		if(!next_one && now.tv_sec - since >= wait && now.tv_sec - b->tried >= DIAL_AGAIN && proven(n)) {
			next_one = n;
		}
	}

	if(next_one && !dialling) {
		dial(next_one);
	}
}
