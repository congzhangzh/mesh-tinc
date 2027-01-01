/*
    moved_peer.c -- leave a dead UDP way at once when the other node has moved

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
   A phone goes from one Wi-Fi to another, and the new one lets no UDP through. Its connection moves within a second or
   two, but the UDP way to it stays trusted until ten questions in a row have no answer: 10 to 16 seconds in which all
   that we send is lost. Fewer questions would leave good ways on any line that loses packets.

   But we are told that it has moved: at the node it is connected to, its new connection takes the place of the old one,
   and that node tells all others. So then we ask at once, and quickly. The node with the connection leaves UDP before it
   asks, as TCP has just shown that it works. The others ask first: they would send through that node, and if it is an
   older tinc, it still sends into the dead way. The first answer brings UDP back.

   A node that connects anew is told all edges, moved or not. Its last word in that is the edge to us (send_everything(),
   then the edge, in ack_h()): only what comes after it is news.
*/

#include "system.h"

#include "connection.h"
#include "edge.h"
#include "logger.h"
#include "moved_peer.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "path_order.h"
#include "protocol.h"
#include "tcp_holepunch.h"

#define LEAVE_AGAIN 10          /* seconds between two times that we leave without asking: as long as ten questions take */
#define ROUND_AGAIN 2           /* seconds between two rounds */
#define WAIT_MIN 1200           /* ms without an answer until the UDP way is left, */
#define WAIT_LAST 800           /* or the round trip and so many: when the last question is asked before that */

/* When the questions of a round are asked, in ms. After that tinc goes on as ever: every 2 seconds while there is data. */
static const int ask_at[] = {0, 400, 800, 1200, 1600, 2000, 2500, 3000};
#define ASKS ((int)(sizeof(ask_at) / sizeof(*ask_at)))
#define ROUND_END 5000          /* ms: then the answer to the last one is here, also on a slow line, and the round is over */

static void moved_peer_timer(void *data);

static int ms_since(const struct timeval *then) {
	struct timeval passed;
	timersub(&now, then, &passed);
	return (int)(MIN(passed.tv_sec, 100000) * 1000 + passed.tv_usec / 1000);
}

static void timer_in(node_t *n, int ms) {
	timeout_add(&n->moved.timer, moved_peer_timer, n, &(struct timeval) {
		ms / 1000, ms % 1000 * 1000
	});
}

/* PathOrder and a pin have their own rules, and by a relay no questions go to it */
static bool is_ours(const node_t *n) {
	return n != myself && n->status.reachable && n->status.sptps && n->via == n && udp_discovery && !n->status.udp_pinned
	       && !path_engine_on(n) && n->direct_path != DIRECT_PATH_TCP && !((myself->options | n->options) & OPTION_TCPONLY);
}

static void begin(node_t *n, bool leave) {
	moved_peer_t *m = &n->moved;

	if(n->udp_ping_rtt > 0) {
		m->rtt = n->udp_ping_rtt;
	}

	if(n->status.udp_confirmed) {
		m->mtu = MAX(m->mtu, n->minmtu);
	}

	m->began = now;
	m->asked = 0;
	m->asking = true;
	m->answered = m->elsewhere = m->again = false;
	m->wait = MAX(WAIT_MIN, m->rtt / 1000 + WAIT_LAST);
	new_line_mark(n);

	if(leave && n->status.udp_confirmed && (!timerisset(&m->left) || ms_since(&m->left) >= LEAVE_AGAIN * 1000)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "%s (%s) has moved: no UDP to it until it answers", n->name, n->hostname);
		m->left = now;
		m->wait = 0;
		udp_unconfirm(n);
	} else {
		logger(DEBUG_TRAFFIC, LOG_INFO, "%s (%s) has moved: %d ms to answer by UDP", n->name, n->hostname, m->wait);
	}

	timer_in(n, 0);
}

static void has_moved(node_t *n, const sockaddr_t *sa, bool leave) {
	moved_peer_t *m = &n->moved;

	if(sa->sa.sa_family == AF_INET || sa->sa.sa_family == AF_INET6) {
		m->told = *sa;
	} else {
		memset(&m->told, 0, sizeof(m->told));   /* any other has pointers of its own */
	}

	if(m->asking && ms_since(&m->began) < ROUND_AGAIN * 1000) {
		m->again = true;
		return;         /* the timer sees to it */
	}

	begin(n, leave);
}

static void moved_peer_timer(void *data) {
	node_t *n = data;
	moved_peer_t *m = &n->moved;
	const int passed = ms_since(&m->began);

	if(!is_ours(n)) {
		m->asking = m->again = false;
		m->mtu = 0;
		return;
	}

	if(m->again && passed >= ROUND_AGAIN * 1000) {
		begin(n, false);
		return;
	}

	if(m->elsewhere) {
		m->elsewhere = false;
		ask_moved_peer(n, NULL, 0);
	}

	const bool fine = m->answered && n->status.udp_confirmed;

	if(m->asked < ASKS && passed >= ask_at[m->asked]) {
		if(!fine && n->status.validkey) {
			/* At the address in the message only if the one we know has not answered by then */
			ask_moved_peer(n, m->asked && node_knob(n, KNOB_UDP_PULL) ? &m->told : NULL, 0);
		}

		do {
			m->asked++;
		} while(m->asked < ASKS && passed >= ask_at[m->asked]);
	}

	if(m->wait && !m->answered && passed >= m->wait) {
		m->wait = 0;

		if(n->status.udp_confirmed) {
			logger(DEBUG_TRAFFIC, LOG_INFO, "%s (%s) has moved and does not answer: no UDP to it until it does", n->name, n->hostname);
			udp_unconfirm(n);
		}
	}

	/* What is next: a question, the end of the wait, the next round, or the end of this one */
	int next = m->asked < ASKS ? ask_at[m->asked] : ROUND_END;

	if(m->wait && !m->answered && (m->wait < next || next == ROUND_END)) {
		next = m->wait;
	}

	if(m->again) {
		next = MIN(next, ROUND_AGAIN * 1000);
	}

	if(next > passed) {
		timer_in(n, next - passed);
	} else {
		m->asking = false;
		m->mtu = 0;
	}
}

void moved_peer_answered(node_t *n, const sockaddr_t *sa, uint16_t len) {
	moved_peer_t *m = &n->moved;

	if(!m->asking || !sa) {
		return;
	}

	if(sockaddrcmp(sa, &n->address)) {
		/* This very packet changes its address, and then UDP waits for an answer from there */
		m->elsewhere = true;
		timer_in(n, 1);
		return;
	}

	m->answered = true;

	/* Until we know the size again, big packets go by TCP. Most likely it is what it was. */
	if(MAX(n->minmtu, len) < m->mtu) {
		ask_moved_peer(n, NULL, m->mtu);
	}
}

void moved_peer_here(node_t *n, const sockaddr_t *sa) {
	if(is_ours(n)) {
		has_moved(n, sa, true);
	}
}

void moved_peer_edge(connection_t *c, node_t *from, node_t *to, const sockaddr_t *sa) {
	if(!c->node || from != c->node) {
		return;         /* passed on by a node that does not hold this connection */
	}

	if(to == myself) {
		c->status.told_all = true;
		return;
	}

	/* If it is connected to us as well, we see for ourselves when that connection moves */
	if(c->status.told_all && !to->connection && is_ours(to)) {
		has_moved(to, sa, false);
	}
}
