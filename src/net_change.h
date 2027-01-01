#ifndef TINC_NET_CHANGE_H
#define TINC_NET_CHANGE_H

/*
    net_change.h -- notice a change of network at once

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

struct connection_t;
struct outgoing_t;

/* The way of our packets to an address: the interface they leave by, and the address they carry */
typedef struct way_t {
	bool known;
	bool lost;              /* there was none when we looked last */
	unsigned int index;
	uint8_t from[16];       /* IPv4 or IPv6, the rest is 0 */
} way_t;

/* Remember the way w. True if it is another one than the one we knew, or if there was none last time. */
extern bool way_changed(way_t *known, const way_t *w);

/* A state of the carrier of an interface, as the system told us. True if the carrier came back. */
extern bool carrier_back(unsigned int index, bool up);

/* Listen to what the system says about interfaces, addresses and routes */
extern void net_change_start(void);
extern void net_change_stop(void);

/* Somebody says that the network changed: ask every neighbour if it is still there, and dial beside the
   connections we have. At most every 2 seconds; what comes earlier is done then. */
extern void network_changed(void);

/* When the network changed last. False if this system does not tell us. */
extern bool net_change_last(struct timeval *when);

/* For 10 seconds after a change a failed dial is tried again after a second */
extern bool net_change_recent(void);

extern void net_change_activated(struct connection_t *c);
extern void net_change_dialling(struct outgoing_t *outgoing);

/* A PONG came. False if it answers an earlier PING than the one we wait for. */
extern bool net_change_pong(struct connection_t *c);

/* Did we ask if this connection still lives, and there is no answer yet? */
extern bool net_change_in_doubt(const struct connection_t *c);

/* Once a second */
extern void net_change_tick(void);

#endif
