#ifndef TINC_PATH_ORDER_H
#define TINC_PATH_ORDER_H

/*
    path_order.h -- PathOrder: one ordered list of address family x protocol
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

#include "system.h"
#include "net.h"
#include "splay_tree.h"
#include "loss.h"

/* PathOrder = udp6, udp4, tcp6, tcp4.
   Stage 1 honours which entries are listed: a family with no entry is not listened on,
   not dialled and not sent on; data goes by UDP only over a family with a -udp entry and
   inside a meta connection only of a family with a -tcp entry.
   Stage 2 honours the order: our data to a node goes on the first entry that is up (the
   engine below), and meta connections are dialled in the order of the list's families.
   Nothing of it goes on the wire. */
typedef enum path_entry_t {
	PATH_IPV4_UDP,
	PATH_IPV4_TCP,
	PATH_IPV6_UDP,
	PATH_IPV6_TCP,
	PATH_ENTRIES,
} path_entry_t;

typedef struct path_order_t {
	uint8_t count;                  /* 0: no list */
	uint8_t entry[PATH_ENTRIES];    /* path_entry_t, in order of preference */
} path_order_t;

/* Where a node's list comes from (node_t.path_source) */
typedef enum path_source_t {
	PATH_SOURCE_LEGACY,             /* no PathOrder: AddressFamily and DirectPath as before, the list is shown only */
	PATH_SOURCE_NODE,               /* the node-wide PathOrder (tinc.conf or conf.d) */
	PATH_SOURCE_HOST,               /* PathOrder in hosts/<name>, cut to the node-wide families */
} path_source_t;

/* Why a PathOrder line was ignored (node_t.path_ignored; myself's is the node-wide line) */
typedef enum path_ignored_t {
	PATH_IGNORED_NONE,
	PATH_IGNORED_BAD,               /* not a valid list */
	PATH_IGNORED_EMPTY,             /* hosts/<name>: nothing left after the cut to the node-wide families */
	PATH_IGNORED_NO_LISTEN,         /* node-wide: none of the listen addresses is in its families */
} path_ignored_t;

/* What our data to a node does under PathOrder (path_order_route) */
typedef enum path_send_t {
	PATH_SEND_AS_IS,                /* no PathOrder on this path: tinc's own rules */
	PATH_SEND_UDP,                  /* by UDP, even where tinc would use TCP (no tcp entry, UDP confirmed) */
	PATH_SEND_TCP,                  /* inside the meta connection (no udp entry for the hop) */
	PATH_SEND_DROP,                 /* our own data with no allowed path: dropped and counted */
} path_send_t;

#define PATH_DROP_LOG_INTERVAL 60       /* seconds between two "dropped" log lines for one node */

/* Stage 2's timers: fixed targets, measured by the tests */
#define PATH_STEP 5                     /* seconds an entry that is not up is tried for */
#define PATH_DOWN 15                    /* seconds without an answer before a UDP entry in use is down */
#define PATH_RECHECK 60                 /* seconds from one try of an entry to the next while it is down */
#define PATH_KEEPALIVE 3                /* seconds between two probes on the UDP entry in use */
#define PATH_GUESSES 4                  /* addresses kept to try per family */
#define PATH_IDLE 10                    /* seconds without traffic for a node before the order stops probing it */

/* One address family's UDP to a node (node_t.path_state.udp[0] IPv4, [1] IPv6) */
typedef struct path_udp_t {
	sockaddr_t addr;                /* where its probes go once heard from */
	sockaddr_t guess[PATH_GUESSES]; /* other addresses to try, taken when a step or a look starts */
	struct timeval heard;           /* its last answer */
	struct timeval sent;            /* its last probe */
	struct timeval asked;           /* when a change made us ask if it is still there, 0 if that is settled */
	struct timeval step;            /* when its current or last step started */
	struct timeval next;            /* when its next step may start */
	struct timeval look;            /* until then it looks for a better address, though it is up */
	struct timeval guess_sent;      /* its last probe to a guess beside the one to addr */
	int rtt;                        /* round trip time of its last probe answered (in microseconds), 0: none */
	uint8_t guesses, turn;
	bool pinged;                    /* its last probe is not answered yet */
	bool repeated;                  /* nor was the one before it: an answer can be to either */
	bool guess_pinged;              /* nor is that one */
	bool moved;                     /* n or we have moved: a look is due as soon as there is traffic */
	bool known;                     /* addr was heard from */
	bool up;
	bool stepping;
	bool name_open;                 /* when guess was taken, a name of this node was not answered yet */
	sockaddr_t came_from;           /* the address its last genuine packet came from, straight from the node */
	size_t came_by;                 /* the listening socket that packet reached */
} path_udp_t;

/* The order applied to one node (node_t.path_state) */
typedef struct path_state_t {
	path_udp_t udp[2];
	uint8_t in_use;                 /* 1 + the entry (path_entry_t) our data goes on; 0: none is up */
	uint8_t dial_pass;              /* do_outgoing_connection(): which family of the dial order it dials */
	int conn_family;                /* the meta connection's family, as last seen */
	struct timeval lost;            /* when the entry in use went down, for the log */
	struct timeval tcp_next;        /* the next try of the first tcp entry's family */
	struct timeval wanted;          /* the last time tinc had traffic for it (try_tx) */
	bool idle;                      /* no traffic for PATH_IDLE s: not probed */
	struct timeval retired_at;      /* when the meta connection it replaced was retired */
	void *retired;                  /* that connection (connection_t), until the peer closes it */
	loss_choice_t choice;           /* which udp entry goes first, by what gets lost */
	path_order_t listed;            /* the list that all this is about */
	path_order_t turned;            /* the same with that udp entry first; count 0: the list as it is */
} path_state_t;

struct node_t;
struct connection_t;

extern bool parse_path_order(const char *value, path_order_t *order);
extern void path_order_list(const path_order_t *order, char *buf, size_t len);

extern void path_order_read_node_wide(void);
extern void path_order_load_node(struct node_t *n, splay_tree_t *config);
extern bool path_order_node_wide(void);
extern void path_order_ignore_node_wide(path_ignored_t why);

extern bool path_family_listed(int family);
extern bool path_meta_allowed(const struct node_t *n, int family);
extern bool path_udp_allowed(const struct node_t *n, int family);
extern bool path_udp_any(const struct node_t *n);
extern bool path_tcp_data_allowed(const struct node_t *n);
extern path_send_t path_order_route(struct node_t *to, const struct node_t *from, const struct node_t *relay,
                                    bool probe, size_t len, bool udp_possible, bool tcponly, bool wish_tcp);

/* Stage 2 */
extern bool path_engine_on(const struct node_t *n);
extern void path_udp_heard(struct node_t *n, const sockaddr_t *sa, bool to_probe);
extern bool path_udp_moves(struct node_t *n, const sockaddr_t *sa);
extern bool path_udp_up_at(const struct node_t *n, const sockaddr_t *sa);
extern void path_udp_came(struct node_t *n, const sockaddr_t *sa, size_t sock);
extern size_t path_udp_sock(const struct node_t *n, const sockaddr_t *sa);
extern void path_udp_forget(struct node_t *n);
extern int path_dial_family(const struct node_t *n);
extern bool path_dial_next(struct node_t *n);
extern int path_dial_rank(const struct node_t *n, int family);
extern void path_order_name_answered(void);

/* The addresses of n, or our own ones, have changed: look for a way to it again, now */
extern void path_order_look(struct node_t *n);
extern void path_retire(struct node_t *n, struct connection_t *old);
extern void path_udp_proven(struct node_t *n);
extern void path_send_probe(struct node_t *n, const sockaddr_t *sa);   /* net_packet.c */
extern struct connection_t *do_path_dial(struct node_t *n, const sockaddr_t *sa);      /* net_socket.c */
extern struct connection_t *do_neighbour_dial(struct outgoing_t *outgoing, const sockaddr_t *sa);

extern void path_order_status(const struct node_t *n, char *list, size_t listlen, char *inuse, size_t inuselen);
extern int path_order_rtt(const struct node_t *n, const char *inuse);

#endif
