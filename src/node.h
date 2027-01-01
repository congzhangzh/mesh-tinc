#ifndef TINC_NODE_H
#define TINC_NODE_H

/*
    node.h -- header for node.c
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

#include "splay_tree.h"
#include "cipher.h"
#include "connection.h"
#include "digest.h"
#include "event.h"
#include "subnet.h"
#include "compression.h"
#include "path_order.h"
#include "loss.h"
#include "relay_choice.h"
#include "neighbour_link.h"
#include "moved_peer.h"

typedef union node_status_t {
	struct {
		bool unused_active: 1;          /* 1 if active (not used for nodes) */
		bool validkey: 1;               /* 1 if we currently have a valid key for him */
		bool waitingforkey: 1;          /* 1 if we already sent out a request */
		bool visited: 1;                /* 1 if this node has been visited by one of the graph algorithms */
		bool reachable: 1;              /* 1 if this node is reachable in the graph */
		bool indirect: 1;               /* 1 if this node is not directly reachable by us */
		bool sptps: 1;                  /* 1 if this node supports SPTPS */
		bool udp_confirmed: 1;          /* 1 if the address is one that we received UDP traffic on */
		bool send_locally: 1;           /* 1 if the next UDP packet should be sent on the local network */
		bool udppacket: 1;              /* 1 if the most recently received packet was UDP */
		bool validkey_in: 1;            /* 1 if we have sent a valid key to him */
		bool has_address: 1;            /* 1 if we know an external address for this node */
		bool ping_sent: 1;              /* 1 if we sent a UDP probe but haven't received the reply yet */
		bool udp_pinned: 1;             /* 1 if the UDP address is pinned by UDPAddress */
	};
	uint32_t value;
} node_status_t;

typedef struct node_t {
	char *name;                             /* name of this node */
	char *hostname;                         /* the hostname of its real ip */
	node_id_t id;                           /* unique node ID (name hash) */
	uint32_t options;                       /* options turned on for this node */

	size_t sock;                            /* Socket to use for outgoing UDP packets */
	sockaddr_t address;                     /* his real (internet) ip to send UDP packets to */
	sockaddr_t udp_pin;                     /* UDPAddress, or AF_UNSPEC if the UDP address is not pinned */
	sockaddr_t udp_taken;                   /* where we do not probe it, because another node is there: said in the log */
	bool udp_pin_port;                      /* true if UDPAddress also fixes the port */
	bool udp_pin_open;                      /* true if the name in UDPAddress is not looked up yet: an answer may change the pin */
	bool punch_asker;                       /* we sent the request of the punch in progress */
	uint8_t punch_step;                     /* next step of the punch schedule (see tcp_holepunch.c) */
	uint8_t punch_nmine;                    /* how many of punch_mine are set */
	int udp_keepalive;                      /* UDPKeepalive from hosts/<name>: seconds between UDP probes while idle, 0 = off */
	uint8_t addr_knob[4];                   /* UDPPull, UDPPassive, TCPPull, TCPPassive from hosts/<name>: KNOB_UNSET, KNOB_YES or KNOB_NO */
	bool udp_relay;                         /* UDPRelay in hosts/<name>: our own data for others may go over it */
	neighbour_t neighbour;                  /* neighbour_link.c */
	moved_peer_t moved;                     /* moved_peer.c */
	bool data_over_tcp;                     /* DataOverTCP in hosts/<name>: our own data to it goes over our meta connection (local only, never in an edge) */
	uint8_t direct_path;                    /* DirectPath from hosts/<name>: a direct_path_t */
	uint8_t punch_npeer6;                   /* how many of punch_v6 are set */
	uint8_t path_source;                    /* PathOrder: where its list comes from, a path_source_t */
	uint8_t path_ignored;                   /* PathOrder: why a line for it was ignored, a path_ignored_t */
	path_order_t path_order;                /* PathOrder from hosts/<name>, cut to our families (PATH_SOURCE_HOST) */
	uint32_t path_drops;                    /* PathOrder: our packets to it dropped, no allowed path up */
	uint32_t came_back;                     /* our own packets for it that came back to us */
	uint32_t relay_drops;                   /* packets for it that we did not relay in a row, for want of a key */
	path_state_t path_state;                /* PathOrder stage 2: the order applied to it */
	loss_way_t loss[2];                     /* its data and ours by UDP, IPv4 and IPv6: how much arrives */
	relay_choice_t relay_choice;            /* the node in between that our own data to it goes over, if we chose one */
	loss_pair_t loss_pair;                  /* our own data to it, whatever way it takes, and its own to us */

	node_status_t status;
	time_t last_state_change;
	time_t last_req_key;
	uint32_t asked_way;                     /* the way that our last key request took, see way_to() */
	time_t stale_answer_since;              /* when we last began to count stale_answers */
	uint8_t stale_answers;                  /* how often we asked again at once, see is_stale_answer() */
	time_t last_punch_req;                  /* last time we asked it for a TCP hole punch */
	time_t last_punch_ans;                  /* last time we answered its TCP hole punch request */
	time_t last_punch_try;                  /* last time DirectPath tried to punch to it */
	time_t udp_wait_since;                  /* DirectPath = udp,tcp: since when its UDP is not confirmed, 0 if it is */
	time_t path_drop_log;                   /* PathOrder: when the last "dropped" line was logged */
	time_t relay_drop_since;                /* when the first of relay_drops was dropped */
	time_t relay_drop_last;                 /* when the last of them was */
	time_t relay_drop_log;                  /* when we last logged that */
#define PUNCH_V6_MAX 3                          /* IPv6 candidates per side in a TCP hole punch */
	sockaddr_t punch_v6[PUNCH_V6_MAX];      /* its IPv6 candidates from its last punch request or answer */
	sockaddr_t punch_mine[PUNCH_V6_MAX];    /* our IPv6 candidates for this punch: the local ends of the pairs */
	sockaddr_t punch_v4;                    /* its address seen in the graph, dialled after the IPv6 pairs; AF_UNSPEC if none */
	timeout_t punch_timer;                  /* runs the punch schedule */

	ecdsa_t *ecdsa;                         /* His public ECDSA key */
	sptps_t sptps;

#ifndef DISABLE_LEGACY
	cipher_t *incipher;                     /* Cipher for UDP packets */
	digest_t *indigest;                     /* Digest for UDP packets */

	cipher_t *outcipher;                    /* Cipher for UDP packets */
	digest_t *outdigest;                    /* Digest for UDP packets */
#endif

	compression_level_t incompression;      /* Compression level, 0 = no compression */
	compression_level_t outcompression;     /* Compression level, 0 = no compression */

	int distance;
	int weighted_distance;
	struct node_t *nexthop;                 /* nearest node from us to him */
	struct edge_t *prevedge;                /* nearest node from him to us */
	struct node_t *via;                     /* next hop for UDP packets */

	splay_tree_t subnet_tree;               /* Pointer to a tree of subnets belonging to this node */

	splay_tree_t edge_tree;                 /* Edges with this node as one of the endpoints */

	struct connection_t *connection;        /* Connection associated with this node (if a direct connection exists) */

	uint32_t sent_seqno;                    /* Sequence number last sent to this node */
	uint32_t received_seqno;                /* Sequence number last received from this node */
	uint32_t received;                      /* Total valid packets received from this node */
	uint32_t farfuture;                     /* Packets in a row that have arrived from the far future */
	uint8_t *late;                          /* Bitfield marking late packets */

	struct timeval udp_reply_sent;          /* Last time a (gratuitous) UDP probe reply was sent */
	struct timeval udp_ping_sent;           /* Last time a UDP probe was sent */
	int udp_ping_rtt;                       /* Round trip time of UDP ping (in microseconds; or -1 if !status.udp_confirmed) */
	timeout_t udp_ping_timeout;             /* Ping timeout event */
	time_t udp_silent_since;                /* since when our probes on a way that worked get no answer */
	int udp_silent;                         /* and so many of them */
	uint8_t line_mark[4];                   /* our UDP questions carry it, see answer_is_of_this_line(); its highest bit says that it is a quick one */
	bool line_marked;                       /* new_line_mark() was called, and that is not over yet */
	time_t line_answered;                   /* when the first answer with the present mark came, 0 if none has */

	struct timeval mtu_ping_sent;           /* Last time a MTU probe was sent */
	struct timeval mtu_forgotten;           /* Last time of forget_node_mtu_soon() */
	bool mtu_forget_due;                    /* and forget_node_mtu() is still to come */
	uint8_t mtu_asked;                      /* so often we have asked since if the new line takes */
	length_t mtu_before;                    /* packets of this size, the one before; 0 if there is nothing to ask */

	bool udp_moved;                         /* its own packet has moved its address, and nothing was answered from there yet */
	struct timeval udp_moved_at;            /* when that was, */
	struct timeval udp_moved_asked;         /* when we last asked at such an address, */
	uint8_t udp_moved_mark[4];              /* what the questions to it carry, and nothing else does; no quick ones */
	timeout_t udp_moved_timer;              /* the next question there, if that was less than a second ago */
	sockaddr_t udp_before;                  /* the address before, */
	length_t udp_moved_mtu;                 /* and how big a packet could be there */

	struct timeval mtu_info_sent;           /* Last time a MTU_INFO message was sent */
	struct timeval udp_info_sent;           /* Last time a UDP_INFO message was sent */

	length_t maxrecentlen;                  /* Maximum size of recently received packets */

	length_t mtu;                           /* Maximum size of packets to send to this node */
	length_t minmtu;                        /* Probed minimum MTU */
	length_t maxmtu;                        /* Probed maximum MTU */
	int mtuprobes;                          /* Number of probes */

	uint64_t in_packets;
	uint64_t in_bytes;
	uint64_t out_packets;
	uint64_t out_bytes;

	struct address_cache_t *address_cache;
} node_t;

/* The receiving knobs: which sources may tell us a node's address */
typedef enum addr_knob_t {
	KNOB_UDP_PULL,          /* UDPPull: what other nodes say about its UDP address (edges, reflexive, UDP_INFO) */
	KNOB_UDP_PASSIVE,       /* UDPPassive: the source of its own direct, authenticated UDP packets */
	KNOB_TCP_PULL,          /* TCPPull: dial it at the recent-address cache and at other nodes' edges */
	KNOB_TCP_PASSIVE,       /* TCPPassive: accept its own incoming meta connection */
} addr_knob_t;

enum {
	KNOB_UNSET = 0,
	KNOB_YES,
	KNOB_NO,
};

extern const char *const addr_knob_name[4];
extern bool addr_knob_default[4];

extern struct node_t *myself;
extern splay_tree_t node_tree;

extern void exit_nodes(void);
extern void free_node(node_t *n);
extern node_t *new_node(const char *name) ATTR_MALLOC ATTR_DEALLOCATOR(free_node);
extern void node_add(node_t *n);
extern void node_del(node_t *n);
extern node_t *lookup_node(char *name);
extern node_t *lookup_node_id(const node_id_t *id);
extern node_t *lookup_node_udp(const sockaddr_t *sa);
extern node_t *lookup_node_udp_id(const sockaddr_t *sa, const node_id_t *id);
extern const node_t *udp_address_taken(const node_t *n, const sockaddr_t *sa);
extern bool dump_nodes(struct connection_t *c);
extern bool dump_traffic(struct connection_t *c);
extern void update_node_udp(node_t *n, const sockaddr_t *sa);

/* The minimum size of a probe is 14 bytes, but since we normally use CBC mode
   encryption, we can add a few extra random bytes without increasing the
   resulting packet size. A type 2 answer has this size, too. */
#define MIN_PROBE_SIZE 18
#define MTU_QUESTIONS 3         /* for one change of our network: two at once, and one a second later */
#define UDP_MOVED_TIME 2        /* whole seconds in which an answer from the address before is a late one: 1 to 2 seconds */
#define LINE_MARK 14                     /* where the mark is in a probe: loss.c has the bytes before it */
#define LINE_MARK_TIME 30                /* seconds that a mark counts after the first answer with it */
extern void new_line_mark(node_t *n);
extern void mark_question(const node_t *n, uint8_t *probe);
#define QUICK_QUESTION 0x80              /* in the last byte of the mark */
extern bool answer_is_of_this_line(node_t *n, const uint8_t *answer, size_t len);
extern void forget_node_mtu_soon(node_t *n);
extern void forget_node_mtu(node_t *n);
extern bool node_mtu_just_forgotten(const node_t *n);
extern length_t node_mtu_to_ask(node_t *n);
extern bool keep_node_mtu(node_t *n, const uint8_t *answer, size_t mtu);
extern bool answer_tells_mtu(const node_t *n, const uint8_t *answer, size_t mtu);
extern void set_node_udp_pin(node_t *n, const sockaddr_t *pin, bool fixed_port);
extern bool node_knob(const node_t *n, addr_knob_t knob);
extern int node_moved_itself(node_t *n, const sockaddr_t *before, length_t mtu, size_t came);
extern bool may_ask_where_it_moved(node_t *n);
extern bool answer_is_from_where_it_moved(const node_t *n, const sockaddr_t *sa, const uint8_t *answer, size_t len);
extern bool node_was_there_before(const node_t *n, const sockaddr_t *sa);
extern bool update_node_udp_from(node_t *n, const sockaddr_t *sa, addr_knob_t source, const char *what);

#endif
