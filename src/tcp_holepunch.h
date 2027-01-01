#ifndef TINC_TCP_HOLEPUNCH_H
#define TINC_TCP_HOLEPUNCH_H

/*
    tcp_holepunch.h -- TCP hole punching (TCP simultaneous open) for meta connections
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

#include "system.h"

#include "node.h"

/* The punch needs a second socket bound to the port we listen on. Only SO_REUSEPORT
   (Linux, the BSDs, macOS) allows that next to a listening socket without letting
   any other process take the port over; Windows' SO_REUSEADDR does exactly that,
   so there TCPHolePunch stays off. */
#if defined(SO_REUSEPORT) && !defined(HAVE_WINDOWS)
#define HAVE_TCP_HOLEPUNCH 1
#endif

/* Extended REQ_KEY request numbers. They travel as "REQ_KEY from to <reqno> ...",
   which every tinc 1.1 relay forwards as-is and an old destination only logs
   ("Unknown extended REQ_KEY request"), so they never break an old node's connection.
   Far above request_t, so they cannot clash with a future upstream request. */
#define REQ_TCP_PUNCH 1000      /* "dial me back": REQ_KEY from to 1000 <from's address> <from's TCP port> */
#define ANS_TCP_PUNCH 1001      /* "dialling you now": REQ_KEY from to 1001 <from's address> <from's TCP port> */

/* Both may carry up to PUNCH_V6_MAX IPv6 candidates after the address: " 6 <address> <port>" each,
   the sender's own global IPv6 addresses (no NAT there, so the receiver can dial them as they are).
   Older nodes read the first address only. */
#define PUNCH_PAIRS_MAX 4       /* IPv6 address pairs tried, one after the other */
#define PUNCH_STEP_SECONDS 6    /* time per pair: longer than the 5 s connect timeout */

/* DirectPath (hosts/<name>): the order in which a direct path to that node is tried.
   udp: today's behaviour, UDP only (the default). udp,tcp: UDP first; if it is not confirmed
   within DIRECT_PATH_UDP_GRACE seconds, punch a direct TCP connection (our data then rides it
   until UDP works). tcp,udp: punch a direct TCP connection at once and send our data over it;
   UDP while there is none. tcp: never UDP to it: no probes, its probes go unanswered, our data
   goes over TCP (the punched connection, or the next hop's). Local: never announced to others. */
typedef enum direct_path_t {
	DIRECT_PATH_UDP,
	DIRECT_PATH_UDP_TCP,
	DIRECT_PATH_TCP_UDP,
	DIRECT_PATH_TCP,
} direct_path_t;

#define DIRECT_PATH_UDP_GRACE 10        /* udp,tcp: seconds without confirmed UDP before punching */
#define DIRECT_PATH_RETRY 30            /* seconds between two punch attempts to the same node */

extern bool parse_direct_path(const char *value, uint8_t *direct_path);
extern const char *direct_path_name(uint8_t direct_path);
extern void direct_path_tick(node_t *n);
extern bool direct_path_data_over_tcp(const node_t *to);

extern void send_punch_request(node_t *n);
extern void punch_read_config(void);
extern bool tcp_punch_h(node_t *from, int reqno, const char *request);

#endif
