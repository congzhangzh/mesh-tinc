#ifndef TINC_MOVED_PEER_H
#define TINC_MOVED_PEER_H

/*
    moved_peer.h -- leave a dead UDP way at once when the other node has moved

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

#include "event.h"
#include "net.h"

struct connection_t;
struct edge_t;
struct node_t;

/* One round of quick questions to a node that has moved */
typedef struct moved_peer_t {
	timeout_t timer;
	struct timeval began;           /* when this round did, */
	struct timeval left;            /* and when we last left its UDP way without asking first */
	sockaddr_t told;                /* where it is by the message that told us */
	int wait;                       /* ms from the beginning until its UDP way is left without an answer, 0 if that is over */
	int rtt;                        /* the round trip we knew before (in microseconds), 0 if we never did */
	uint8_t asked;                  /* how many questions of this round are sent */
	bool asking;                    /* a round is on */
	bool answered;                  /* and one of them has been answered */
	bool elsewhere;                 /* its answer came from a new address: ask there at once */
	bool again;                     /* it has moved once more, too soon for a new round */
	uint16_t mtu;                   /* the packet size before: the first to be asked for */
} moved_peer_t;

/* n's connection to us has taken the place of the one before: TCP works there, of UDP we do not know. */
extern void moved_peer_here(struct node_t *n, const sockaddr_t *sa);

/* c told us of this edge. Is it about a node that has moved? */
extern void moved_peer_edge(struct connection_t *c, struct node_t *from, struct node_t *to, const sockaddr_t *sa);

/* An answer of n from this address to a question that carries the present mark: packets of this size get there */
extern void moved_peer_answered(struct node_t *n, const sockaddr_t *sa, uint16_t len);

#endif
