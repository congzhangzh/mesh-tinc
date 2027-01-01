#ifndef TINC_NEIGHBOUR_LINK_H
#define TINC_NEIGHBOUR_LINK_H

/*
    neighbour_link.h -- link the computers of one home when their center is gone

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

/* Included by node.h, where sockaddr_t is known already */

struct node_t;
struct outgoing_t;
struct connection_t;

/* What we know of a node as a neighbour in the same home */
typedef struct neighbour_t {
	bool never;                     /* NeighbourLink = no in hosts/<name>: do not dial it for this */
	bool on_map;                    /* the map leads to it without the connections in doubt */
	sockaddr_t address;             /* the last home address from which it answered a probe by UDP, */
	struct timeval answered;        /* and when */
	struct timeval doubt;           /* since when the map does not lead to it for sure, 0 if it does */
	time_t lost;                    /* when it fell off the map, */
	bool ours;                      /* and was that because we lost a connection? */
	time_t tried;                   /* when we dialled it last */
} neighbour_t;

extern bool neighbour_link;             /* NeighbourLink */

/* n answered a probe, by UDP and directly, from this address */
extern void neighbour_answered(struct node_t *n, const sockaddr_t *sa);

/* The connection of this outgoing_t is gone: free it */
extern void neighbour_link_gone(struct outgoing_t *outgoing);

/* A connection that was on the map is about to be closed */
extern void neighbour_connection_lost(const struct connection_t *c);

/* Once a second */
extern void neighbour_link_tick(void);

#endif
