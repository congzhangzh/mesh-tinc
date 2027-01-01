/*
    net_packet.c -- Handles in- and outgoing VPN packets
    Copyright (C) 1998-2005 Ivo Timmermans,
                  2000-2022 Guus Sliepen <guus@tinc-vpn.org>
                  2010      Timothy Redaelli <timothy@redaelli.eu>
                  2010      Brandon Black <blblack@gmail.com>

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

#ifdef HAVE_ZLIB
#define ZLIB_CONST
#include <zlib.h>

#endif

#ifdef HAVE_LZO
#include LZO1X_H
#endif

#ifdef HAVE_LZ4
#include <lz4.h>
#endif

#include "address_cache.h"
#include "cipher.h"
#include "conf.h"
#include "connection.h"
#include "compression.h"
#include "crypto.h"
#include "digest.h"
#include "device.h"
#include "ethernet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "protocol.h"
#include "random.h"
#include "route.h"
#include "tcp_holepunch.h"
#include "path_order.h"
#include "utils.h"
#include "xalloc.h"

int keylifetime = 0;
#ifdef HAVE_LZO
static char lzo_wrkmem[LZO1X_999_MEM_COMPRESS > LZO1X_1_MEM_COMPRESS ? LZO1X_999_MEM_COMPRESS : LZO1X_1_MEM_COMPRESS];
#endif

#ifdef HAVE_LZ4

#ifdef HAVE_LZ4_BUILTIN
static LZ4_stream_t lz4_stream;
#else
static void *lz4_state = NULL;
#endif // HAVE_LZ4_BUILTIN

#endif // HAVE_LZ4

static void send_udppacket(node_t *, vpn_packet_t *);
static void probe_at(node_t *n, const sockaddr_t *sa, size_t sock, size_t len);

static bool rx_late_answer;     /* the packet was an answer from where the node was before: its address stays */

unsigned replaywin = 32;
bool localdiscovery = true;
bool udp_discovery = true;
int udp_discovery_keepalive_interval = 5;
int udp_discovery_interval = 2;
int udp_discovery_timeout = 30;

/* A UDP way that worked is dead when so many probes in a row, in at least so many seconds, get no answer. Not fewer:
   where a fifth is lost each way, ten in a row happen by chance about once in two days. */
#define UDP_SILENT_PROBES 10
#define UDP_SILENT_TIME 10

#define MAX_SEQNO 1073741824

static void try_fix_mtu(node_t *n) {
	if(n->mtuprobes < 0) {
		return;
	}

	if(n->mtuprobes == 20 || n->minmtu >= n->maxmtu) {
		if(n->minmtu > n->maxmtu) {
			n->minmtu = n->maxmtu;
		} else {
			n->maxmtu = n->minmtu;
		}

		n->mtu = n->minmtu;
		logger(DEBUG_TRAFFIC, LOG_INFO, "Fixing MTU of %s (%s) to %d after %d probes", n->name, n->hostname, n->mtu, n->mtuprobes);
		n->mtuprobes = -1;
	}
}

static void reduce_mtu(node_t *n, int mtu) {
	if(mtu < MINMTU) {
		mtu = MINMTU;
	}

	if(n->maxmtu > mtu) {
		n->maxmtu = mtu;
	}

	if(n->mtu > mtu) {
		n->mtu = mtu;
	}

	try_fix_mtu(n);
}

/* PathOrder stage 2: the address a UDP packet being handled came from (NULL: not by UDP
   from the node itself), and the address our next UDP packet must go to (NULL: tinc chooses) */
static const sockaddr_t *path_rx_addr;

/* The record that was received last is data */
static bool rx_data;
static const sockaddr_t *path_tx_addr;

/* The listening sockets that go with them: the one that packet came in on, and the one to send by */
static size_t path_rx_sock;
static size_t path_tx_sock;

/* The probe being sent is an answer: it goes where the question came from, whoever else is there */
static bool probe_reply;

/* The probe being sent is one of several in a row, for moved_peer.c: its answer must not be timed */
static bool quick_question;

/* The UDP packet being handled came from an address that we do not know as that of its sender or of a relay */
static bool rx_unknown_relay;

static void udp_probe_timeout_handler(void *data) {
	node_t *n = data;

	if(!n->status.udp_confirmed) {
		return;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Too much time has elapsed since last UDP ping response from %s (%s), stopping UDP communication", n->name, n->hostname);
	udp_unconfirm(n);
}

/* Send nothing but probes to its UDP address until one is answered */
void udp_unconfirm(node_t *n) {
	n->status.udp_confirmed = false;
	n->udp_silent = 0;
	n->udp_ping_rtt = -1;
	n->maxrecentlen = 0;
	n->mtuprobes = 0;
	n->mtu_forget_due = false;      /* it is forgotten now */
	n->mtu_before = 0;
	n->minmtu = 0;
	n->maxmtu = MTU;
}

static void send_udp_probe_reply(node_t *n, vpn_packet_t *packet, length_t len) {
	if(!n->status.sptps && !n->status.validkey) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Trying to send UDP probe reply to %s (%s) but we don't have his key yet", n->name, n->hostname);
		return;
	}

	/* Type 2 probe replies were introduced in protocol 17.3 */
	if((n->options >> 24) >= 3) {
		DATA(packet)[0] = 2;
		uint16_t len16 = htons(len);
		memcpy(DATA(packet) + 1, &len16, 2);
		packet->len = MIN_PROBE_SIZE;
		logger(DEBUG_TRAFFIC, LOG_INFO, "Sending type 2 probe reply length %u to %s (%s)", len, n->name, n->hostname);

	} else {
		/* Legacy protocol: n won't understand type 2 probe replies. */
		DATA(packet)[0] = 1;
		logger(DEBUG_TRAFFIC, LOG_INFO, "Sending type 1 probe reply length %u to %s (%s)", len, n->name, n->hostname);
	}

	/* Temporarily set udp_confirmed, so that the reply is sent
	   back exactly the way it came in. */

	bool udp_confirmed = n->status.udp_confirmed;
	n->status.udp_confirmed = true;
	probe_reply = true;
	send_udppacket(n, packet);
	probe_reply = false;
	n->status.udp_confirmed = udp_confirmed;
}

/* n has answered from its new address. Without a size all our data would still go by TCP: ask for the one it had, which
   it most likely has again, and for the smallest we search from. Only what is answered counts. */
static void ask_size_there(node_t *n) {
	const sockaddr_t known = n->address;

	if(n->udp_moved_mtu > MINMTU || !n->udp_moved_mtu) {
		probe_at(n, &known, n->sock, MINMTU);
	}

	if(n->udp_moved_mtu) {
		probe_at(n, &known, n->sock, n->udp_moved_mtu);
	}
}

/* One small question to exactly the address that n's own packet came from */
static void ask_where_it_moved(void *data) {
	node_t *n = data;
	timeout_del(&n->udp_moved_timer);

	if(n->udp_moved && n->status.reachable) {
		const sockaddr_t there = n->address;
		probe_at(n, &there, n->sock, MIN_PROBE_SIZE);
	}
}

static void udp_probe_h(node_t *n, vpn_packet_t *packet, length_t len) {
	/* Probes are about the direct way, nobody relays them. This one must not confirm an address. */
	if(rx_unknown_relay) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Ignoring UDP probe from %s (%s) that came through an unknown relay", n->name, n->hostname);
		return;
	}

	if(!DATA(packet)[0]) {
		/* DirectPath = tcp: no UDP with it, so its UDP never gets confirmed and it uses TCP too */
		if(n->direct_path == DIRECT_PATH_TCP) {
			logger(DEBUG_TRAFFIC, LOG_INFO, "Ignoring UDP probe request from %s (%s): DirectPath = tcp", n->name, n->hostname);
			return;
		}

		/* PathOrder without a udp entry for it: the same */
		if(!path_udp_any(n)) {
			logger(DEBUG_TRAFFIC, LOG_INFO, "Ignoring UDP probe request from %s (%s): PathOrder names no udp entry", n->name, n->hostname);
			return;
		}

		logger(DEBUG_TRAFFIC, LOG_INFO, "Got UDP probe request %d from %s (%s)", packet->len, n->name, n->hostname);

		/* PathOrder: answer by the family the request came by, so that the asker learns that
		   family works; a pin wins (tinc answers by the pin). And from the socket it came in on:
		   a firewall or NAT on the way expects the answer from the port that was asked. */
		loss_probe_h(n, path_rx_addr, DATA(packet), len);
		path_tx_addr = path_engine_on(n) && !n->status.udp_pinned ? path_rx_addr : NULL;
		path_tx_sock = path_rx_sock;
		send_udp_probe_reply(n, packet, len);
		path_tx_addr = NULL;
		return;
	}

	const bool proven = answer_is_from_where_it_moved(n, path_rx_addr, DATA(packet), packet->len);

	if(!proven && !answer_is_of_this_line(n, DATA(packet), packet->len)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Got type %d UDP probe reply %d from %s (%s), not to a question we asked on this line", DATA(packet)[0], len, n->name, n->hostname);
		return;
	}

	if(path_rx_addr && node_was_there_before(n, path_rx_addr)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Got type %d UDP probe reply %d from %s (%s) from where it was before", DATA(packet)[0], len, n->name, n->hostname);
		rx_late_answer = true;
		return;
	}

	loss_answer_h(n, path_rx_addr, DATA(packet), len);
	n->udp_silent = 0;

	if(proven) {
		n->udp_moved = false;
	}

	if(path_rx_addr) {
		neighbour_answered(n, path_rx_addr);
	}

	if(DATA(packet)[0] == 2) {
		// It's a type 2 probe reply, use the length field inside the packet
		uint16_t len16;
		memcpy(&len16, DATA(packet) + 1, 2);
		len = ntohs(len16);
	}

	/* The time is that of the last question, and several quick ones can be under way */
	const bool quick = n->line_marked && (DATA(packet)[LINE_MARK + 3] & QUICK_QUESTION);

	if(n->status.ping_sent && !quick) {  // a probe in flight
		gettimeofday(&now, NULL);
		struct timeval rtt;
		timersub(&now, &n->udp_ping_sent, &rtt);
		n->udp_ping_rtt = (int)(rtt.tv_sec * 1000000 + rtt.tv_usec);
		n->status.ping_sent = false;
		logger(DEBUG_TRAFFIC, LOG_INFO, "Got type %d UDP probe reply %d from %s (%s) rtt=%d.%03d", DATA(packet)[0], len, n->name, n->hostname, n->udp_ping_rtt / 1000, n->udp_ping_rtt % 1000);
	} else {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Got type %d UDP probe reply %d from %s (%s)", DATA(packet)[0], len, n->name, n->hostname);
	}

	/* PathOrder: the order keeps each family's UDP state and confirms n->address itself
	   (path_order.c); only the MTU part below is tinc's, for the address in use. */
	if(path_engine_on(n)) {
		if(path_rx_addr) {
			path_udp_heard(n, path_rx_addr, len == MIN_PROBE_SIZE);
		}

		if(proven) {
			path_udp_proven(n);
		}

		if(!path_rx_addr || !n->status.udp_confirmed || sockaddrcmp(path_rx_addr, &n->address)) {
			return;
		}

		goto mtu;
	}

	if(n->udp_moved) {
		return;         /* n has answered, but not to what we asked at its new address */
	}

	/* It's a valid reply: now we know bidirectional communication
	   is possible using the address and socket that the reply
	   packet used. */
	if(!n->status.udp_confirmed) {
		n->status.udp_confirmed = true;

		if(!n->address_cache) {
			n->address_cache = open_address_cache(n);
		}

		if(n->connection && n->connection->edge) {
			reset_address_cache(n->address_cache);
			add_recent_address(n->address_cache, &n->connection->edge->address);
		}
	}

	// Reset the UDP ping timer.

	if(udp_discovery) {
		timeout_del(&n->udp_ping_timeout);
		timeout_add(&n->udp_ping_timeout, &udp_probe_timeout_handler, n, &(struct timeval) {
			udp_discovery_timeout, 0
		});
	}

	moved_peer_answered(n, path_rx_addr, len);

mtu:

	if(proven && n->status.udp_confirmed) {
		ask_size_there(n);
	}

	if(!answer_tells_mtu(n, DATA(packet), len)) {
		return;
	}

	if(keep_node_mtu(n, DATA(packet), len)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Packets of %d bytes get to %s (%s) on the new line, too", len, n->name, n->hostname);
	}

	if(len > n->maxmtu) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Increase in PMTU to %s (%s) detected, restarting PMTU discovery", n->name, n->hostname);
		n->minmtu = len;
		n->maxmtu = MTU;
		/* Set mtuprobes to 1 so that try_mtu() doesn't reset maxmtu */
		n->mtuprobes = 1;
		return;
	} else if(n->mtuprobes < 0 && len == n->maxmtu) {
		/* We got a maxmtu sized packet, confirming the PMTU is still valid. */
		n->mtuprobes = -1;
		n->mtu_ping_sent = now;
	}

	/* If applicable, raise the minimum supported MTU */

	if(n->minmtu < len) {
		n->minmtu = len;
		try_fix_mtu(n);
	}
}

static length_t compress_packet_lz4(uint8_t *dest, length_t dest_len, const uint8_t *source, length_t len) {
#ifdef HAVE_LZ4
#ifdef HAVE_LZ4_BUILTIN
	return LZ4_compress_fast_extState(&lz4_stream, (const char *) source, (char *) dest, len, dest_len, 0);
#else

	/* @FIXME: Put this in a better place, and free() it too. */
	if(lz4_state == NULL) {
		lz4_state = xmalloc(LZ4_sizeofState());
	}

	return LZ4_compress_fast_extState(lz4_state, (const char *) source, (char *) dest, len, dest_len, 0);
#endif /* HAVE_LZ4_BUILTIN */
#endif /* HAVE_LZ4 */
	return 0;
}

static length_t compress_packet_lzo(uint8_t *dest, length_t dest_len, const uint8_t *source, length_t len, compression_level_t level) {
#ifdef HAVE_LZO
	lzo_uint lzolen = dest_len;
	int result;

	if(level == COMPRESS_LZO_HI) {
		result = lzo1x_999_compress(source, len, dest, &lzolen, lzo_wrkmem);
	} else { // level == COMPRESS_LZO_LO
		result = lzo1x_1_compress(source, len, dest, &lzolen, lzo_wrkmem);
	}

	if(result == LZO_E_OK) {
		return lzolen;
	}

#endif /* HAVE_LZO */

	return 0;
}

static length_t compress_packet_zlib(uint8_t *dest, length_t dest_len, const uint8_t *source, length_t len, compression_level_t level) {
#ifdef HAVE_ZLIB
	unsigned long result_len = dest_len;

	if(compress2(dest, &result_len, source, len, level) == Z_OK) {
		return result_len;
	}

#endif /* HAVE_ZLIB */

	return 0;
}

static length_t compress_packet(uint8_t *dest, length_t dest_len, const uint8_t *source, length_t len, compression_level_t level) {
	switch(level) {

	case COMPRESS_LZ4:
		return compress_packet_lz4(dest, dest_len, source, len);

	case COMPRESS_LZO_HI:
	case COMPRESS_LZO_LO:
		return compress_packet_lzo(dest, dest_len, source, len, level);

	case COMPRESS_ZLIB_9:
	case COMPRESS_ZLIB_8:
	case COMPRESS_ZLIB_7:
	case COMPRESS_ZLIB_6:
	case COMPRESS_ZLIB_5:
	case COMPRESS_ZLIB_4:
	case COMPRESS_ZLIB_3:
	case COMPRESS_ZLIB_2:
	case COMPRESS_ZLIB_1: {
		return compress_packet_zlib(dest, dest_len, source, len, level);
	}

	case COMPRESS_NONE:
		if(dest_len >= len) {
			memcpy(dest, source, len);
			return len;
		} else {
			return 0;
		}

	default:
		return 0;
	}
}

static length_t uncompress_packet(uint8_t *dest, length_t dest_len, const uint8_t *source, length_t len, compression_level_t level) {
	switch(level) {
#ifdef HAVE_LZ4

	case COMPRESS_LZ4:

		return LZ4_decompress_safe((char *)source, (char *) dest, len, dest_len);

#endif
#ifdef HAVE_LZO

	case COMPRESS_LZO_HI:
	case COMPRESS_LZO_LO: {
		lzo_uint lzo_len = dest_len;

		if(lzo1x_decompress_safe(source, len, dest, &lzo_len, NULL) == LZO_E_OK) {
			return lzo_len;
		} else {
			return 0;
		}
	}

#endif
#ifdef HAVE_ZLIB

	case COMPRESS_ZLIB_9:
	case COMPRESS_ZLIB_8:
	case COMPRESS_ZLIB_7:
	case COMPRESS_ZLIB_6:
	case COMPRESS_ZLIB_5:
	case COMPRESS_ZLIB_4:
	case COMPRESS_ZLIB_3:
	case COMPRESS_ZLIB_2:
	case COMPRESS_ZLIB_1: {
		static z_stream stream;

		if(stream.next_in) {
			inflateReset(&stream);
		} else {
			inflateInit(&stream);
		}

		stream.next_in = source;
		stream.avail_in = len;
		stream.next_out = dest;
		stream.avail_out = dest_len;
		stream.total_out = 0;

		if(inflate(&stream, Z_FINISH) == Z_STREAM_END) {
			return stream.total_out;
		} else {
			return 0;
		}
	}

#endif

	case COMPRESS_NONE:
		if(dest_len >= len) {
			memcpy(dest, source, len);
			return len;
		} else {
			return 0;
		}

	default:
		return 0;
	}
}

/* VPN packet I/O */

static void receive_packet(node_t *n, vpn_packet_t *packet) {
	logger(DEBUG_TRAFFIC, LOG_DEBUG, "Received packet of %d bytes from %s (%s)",
	       packet->len, n->name, n->hostname);

	n->in_packets++;
	n->in_bytes += packet->len;

	route(n, packet);
}

static bool try_mac(node_t *n, const vpn_packet_t *inpkt) {
	if(n->status.sptps) {
		return sptps_verify_datagram(&n->sptps, DATA(inpkt), inpkt->len);
	}

#ifdef DISABLE_LEGACY
	return false;
#else

	if(!n->status.validkey_in || !digest_active(n->indigest) || (size_t)inpkt->len < sizeof(seqno_t) + digest_length(n->indigest)) {
		return false;
	}

	return digest_verify(n->indigest, inpkt->data, inpkt->len - digest_length(n->indigest), inpkt->data + inpkt->len - digest_length(n->indigest));
#endif
}

static bool receive_udppacket(node_t *n, vpn_packet_t *inpkt) {
	if(n->status.sptps) {
		if(!n->sptps.state) {
			if(!n->status.waitingforkey) {
				logger(DEBUG_TRAFFIC, LOG_DEBUG, "Got packet from %s (%s) but we haven't exchanged keys yet", n->name, n->hostname);
				send_req_key(n);
			} else {
				logger(DEBUG_TRAFFIC, LOG_DEBUG, "Got packet from %s (%s) but he hasn't got our key yet", n->name, n->hostname);
			}

			return false;
		}

		n->status.udppacket = true;
		bool result = sptps_receive_data(&n->sptps, DATA(inpkt), inpkt->len);
		n->status.udppacket = false;

		if(!result) {
			/* Uh-oh. It might be that the tunnel is stuck in some corrupted state,
			   so let's restart SPTPS in case that helps. But don't do that too often
			   to prevent storms, and because that would make life a little too easy
			   for external attackers trying to DoS us. */
			if(sptps_is_stuck(n)) {
				logger(DEBUG_PROTOCOL, LOG_ERR, "Failed to decode UDP packet from %s (%s), restarting SPTPS", n->name, n->hostname);
				send_req_key(n);
			}

			return false;
		}

		return true;
	}

#ifdef DISABLE_LEGACY
	return false;
#else
	vpn_packet_t pkt1, pkt2;
	vpn_packet_t *pkt[] = { &pkt1, &pkt2, &pkt1, &pkt2 };
	int nextpkt = 0;
	size_t outlen;
	pkt1.offset = DEFAULT_PACKET_OFFSET;
	pkt2.offset = DEFAULT_PACKET_OFFSET;

	if(!n->status.validkey_in) {
		logger(DEBUG_TRAFFIC, LOG_DEBUG, "Got packet from %s (%s) but he hasn't got our key yet", n->name, n->hostname);
		return false;
	}

	/* Check packet length */

	if((size_t)inpkt->len < sizeof(seqno_t) + digest_length(n->indigest)) {
		logger(DEBUG_TRAFFIC, LOG_DEBUG, "Got too short packet from %s (%s)",
		       n->name, n->hostname);
		return false;
	}

	/* It's a legacy UDP packet, the data starts after the seqno */

	inpkt->offset += sizeof(seqno_t);

	/* Check the message authentication code */

	if(digest_active(n->indigest)) {
		inpkt->len -= digest_length(n->indigest);

		if(!digest_verify(n->indigest, SEQNO(inpkt), inpkt->len, SEQNO(inpkt) + inpkt->len)) {
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "Got unauthenticated packet from %s (%s)", n->name, n->hostname);
			return false;
		}
	}

	/* Decrypt the packet */

	if(cipher_active(n->incipher)) {
		vpn_packet_t *outpkt = pkt[nextpkt++];
		outlen = MAXSIZE;

		if(!cipher_decrypt(n->incipher, SEQNO(inpkt), inpkt->len, SEQNO(outpkt), &outlen, true)) {
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "Error decrypting packet from %s (%s)", n->name, n->hostname);
			return false;
		}

		outpkt->len = outlen;
		inpkt = outpkt;
	}

	/* Check the sequence number */

	seqno_t seqno;
	memcpy(&seqno, SEQNO(inpkt), sizeof(seqno));
	seqno = ntohl(seqno);
	inpkt->len -= sizeof(seqno);

	if(replaywin) {
		if(seqno != n->received_seqno + 1) {
			if(seqno >= n->received_seqno + replaywin * 8) {
				if(n->farfuture++ < replaywin >> 2) {
					logger(DEBUG_TRAFFIC, LOG_WARNING, "Packet from %s (%s) is %d seqs in the future, dropped (%u)",
					       n->name, n->hostname, seqno - n->received_seqno - 1, n->farfuture);
					return false;
				}

				logger(DEBUG_TRAFFIC, LOG_WARNING, "Lost %d packets from %s (%s)",
				       seqno - n->received_seqno - 1, n->name, n->hostname);
				memset(n->late, 0, replaywin);
			} else if(seqno <= n->received_seqno) {
				if((n->received_seqno >= replaywin * 8 && seqno <= n->received_seqno - replaywin * 8) || !(n->late[(seqno / 8) % replaywin] & (1 << seqno % 8))) {
					logger(DEBUG_TRAFFIC, LOG_WARNING, "Got late or replayed packet from %s (%s), seqno %d, last received %d",
					       n->name, n->hostname, seqno, n->received_seqno);
					return false;
				}
			} else {
				for(seqno_t i = n->received_seqno + 1; i < seqno; i++) {
					n->late[(i / 8) % replaywin] |= 1 << i % 8;
				}
			}
		}

		n->farfuture = 0;
		n->late[(seqno / 8) % replaywin] &= ~(1 << seqno % 8);
	}

	if(seqno > n->received_seqno) {
		n->received_seqno = seqno;
	}

	n->received++;

	if(n->received_seqno > MAX_SEQNO) {
		regenerate_key();
	}

	/* Decompress the packet */

	length_t origlen = inpkt->len;

	if(n->incompression != COMPRESS_NONE) {
		vpn_packet_t *outpkt = pkt[nextpkt++];
		outpkt->len = uncompress_packet(DATA(outpkt), MAXSIZE - outpkt->offset, DATA(inpkt), inpkt->len, n->incompression);

		if(!outpkt->len) {
			logger(DEBUG_TRAFFIC, LOG_ERR, "Error while uncompressing packet from %s (%s)",
			       n->name, n->hostname);
			return false;
		}

		inpkt = outpkt;

		if(origlen > MTU / 64 + 20) {
			origlen -= MTU / 64 + 20;
		} else {
			origlen = 0;
		}
	}

	if(inpkt->len > n->maxrecentlen) {
		n->maxrecentlen = inpkt->len;
	}

	inpkt->priority = 0;

	if(!DATA(inpkt)[12] && !DATA(inpkt)[13]) {
		udp_probe_h(n, inpkt, origlen);
	} else {
		receive_packet(n, inpkt);
	}

	return true;
#endif
}

void receive_tcppacket(connection_t *c, const char *buffer, size_t len) {
	vpn_packet_t outpkt;
	outpkt.offset = DEFAULT_PACKET_OFFSET;

	if(len > sizeof(outpkt.data) - outpkt.offset) {
		return;
	}

	outpkt.len = len;

	if(c->options & OPTION_TCPONLY) {
		outpkt.priority = 0;
	} else {
		outpkt.priority = -1;
	}

	memcpy(DATA(&outpkt), buffer, len);

	receive_packet(c->node, &outpkt);
}

/* Do we have a connection with n, and n has not lost it? If the network of n changes, it can lose its end of the
   connection without a word to us. When it is back by another way, it says there that its edge to us is gone. Our end
   looks well until we have asked for a sign of life, and what we send into it meanwhile is lost.
   A new connection counts at once: n tells of its edge only when it has our ACK, one round trip after we are ready.
   Not asked is whether n is its own nexthop: with TCPOnly for some links only it need not be, and all is well. */
static bool is_neighbour(const node_t *n) {
	const connection_t *c = n->connection;
	return c && c->edge && (c->edge->reverse || !c->status.edge_met);
}

/* Is n a neighbour with which TCPOnly holds? Then try_tx_sptps() never asks it for a key: our own packets go to it as
   plain PACKETs inside the meta connection. So nothing may wait for such a key either, see receive_tcppacket_sptps(). */
static bool tcponly_neighbour(const node_t *n) {
	return is_neighbour(n) && ((myself->options | n->options) & OPTION_TCPONLY);
}

#define RELAY_DROP_PATIENCE 10          /* seconds: drops are normal while a key is on its way */
#define RELAY_DROP_LOG_INTERVAL 60

/* We drop a packet that we should relay to this node, because we have no key for it (yet). Say so once that goes on. */
static void log_relay_drop(node_t *to) {
	/* Did the drops begin only now? */
	if(!to->relay_drops || to->relay_drop_since < to->last_state_change || now.tv_sec - to->relay_drop_last > RELAY_DROP_LOG_INTERVAL) {
		to->relay_drops = 0;
		to->relay_drop_since = now.tv_sec;
	}

	to->relay_drops++;
	to->relay_drop_last = now.tv_sec;

	if(now.tv_sec - to->relay_drop_since >= RELAY_DROP_PATIENCE && now.tv_sec - to->relay_drop_log >= RELAY_DROP_LOG_INTERVAL) {
		to->relay_drop_log = now.tv_sec;
		logger(DEBUG_ALWAYS, LOG_WARNING, "Cannot relay TCP packets to %s (%s): no key for it after %ld seconds, %u packets dropped so far",
		       to->name, to->hostname, (long)(now.tv_sec - to->relay_drop_since), to->relay_drops);
	}
}

/* We sent this packet on its way to somebody else, and it is here again, because a node on that way thinks that we
   are nearer. To send it again would never end. */
bool own_packet_came_back(node_t *to, const node_t *from) {
	if(from != myself || to == myself) {
		return false;
	}

	to->came_back++;
	logger(DEBUG_TRAFFIC, LOG_WARNING, "Our own packet for %s (%s) came back, dropping it (%"PRIu32" so far)", to->name, to->hostname, to->came_back);
	return true;
}

bool receive_tcppacket_sptps(connection_t *c, const char *data, size_t len) {
	const char *packet = data;
	const size_t packetlen = len;

	if(len < sizeof(node_id_t) + sizeof(node_id_t)) {
		logger(DEBUG_PROTOCOL, LOG_ERR, "Got too short TCP SPTPS packet from %s (%s)", c->name, c->hostname);
		return false;
	}

	node_t *to = lookup_node_id((node_id_t *)data);
	data += sizeof(node_id_t);
	len -= sizeof(node_id_t);

	if(!to) {
		logger(DEBUG_PROTOCOL, LOG_ERR, "Got TCP SPTPS packet from %s (%s) with unknown destination ID", c->name, c->hostname);
		return true;
	}

	node_t *from = lookup_node_id((node_id_t *)data);
	data += sizeof(node_id_t);
	len -= sizeof(node_id_t);

	if(!from) {
		logger(DEBUG_PROTOCOL, LOG_ERR, "Got TCP SPTPS packet from %s (%s) with unknown source ID", c->name, c->hostname);
		return true;
	}

	if(!to->status.reachable) {
		/* This can happen in the form of a race condition
		   if the node just became unreachable. */
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot relay TCP packet from %s (%s) because the destination, %s (%s), is unreachable", from->name, from->hostname, to->name, to->hostname);
		return true;
	}

	if(own_packet_came_back(to, from)) {
		return true;
	}

	if(to == myself && !from->status.reachable) {
		/* It was on its way when its sender fell off the map. There are no keys for it any more,
		   and no way to ask for new ones: the nexthop that we remember is an old one. */
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Got TCP packet from %s (%s) which is not reachable", from->name, from->hostname);
		return true;
	}

	/* Help the sender reach us over UDP.
	   Note that we only do this if we're the destination or the static relay;
	   otherwise every hop would initiate its own UDP info message, resulting in elevated chatter. */
	if(to->via == myself) {
		send_udp_info(myself, from);
	}

	/* If we're not the final recipient, relay the packet. */

	if(to != myself) {
		if(tcponly_neighbour(to) && OPTION_VERSION(to->connection->options) >= 7) {
			/* We ask it for no key, and need none: the packet is sealed for it. It goes on as it came, over our own
			   connection with the recipient. Not to its nexthop: that can be another node (if TCPOnly holds for some links
			   only), and then two nodes could send the packet to each other for ever. */
			logger(DEBUG_TRAFFIC, LOG_INFO, "Sending packet from %s (%s) to %s (%s) via %s (%s) (TCP)", from->name, from->hostname, to->name, to->hostname, to->name, to->hostname);
			send_sptps_tcppacket(to->connection, packet, packetlen);
		} else if(to->status.validkey) {
			to->relay_drops = 0;
			send_sptps_data(to, from, 0, data, len);
		} else {
			log_relay_drop(to);
		}

		try_tx(to, true);
		return true;
	}

	/* The packet is for us */

	if(!sptps_receive_data(&from->sptps, data, len)) {
		/* Uh-oh. It might be that the tunnel is stuck in some corrupted state,
		   so let's restart SPTPS in case that helps. But don't do that too often
		   to prevent storms. */
		if(sptps_is_stuck(from)) {
			logger(DEBUG_PROTOCOL, LOG_ERR, "Failed to decode raw TCP packet from %s (%s), restarting SPTPS", from->name, from->hostname);
			send_req_key(from);
		}

		return true;
	}

	send_mtu_info(myself, from, MTU);
	return true;
}

static void send_sptps_packet(node_t *n, vpn_packet_t *origpkt) {
	if(!n->status.validkey && !is_neighbour(n)) {
		return;
	}

	uint8_t type = 0;
	int offset = 0;

	if((!(DATA(origpkt)[12] | DATA(origpkt)[13])) && (n->sptps.outstate))  {
		sptps_send_record(&n->sptps, PKT_PROBE, DATA(origpkt), origpkt->len);
		return;
	}

	if(routing_mode == RMODE_ROUTER) {
		offset = 14;
	} else {
		type = PKT_MAC;
	}

	if(origpkt->len < offset) {
		return;
	}

	vpn_packet_t outpkt;

	if(n->outcompression != COMPRESS_NONE) {
		outpkt.offset = 0;
		length_t len = compress_packet(DATA(&outpkt) + offset, MAXSIZE - offset, DATA(origpkt) + offset, origpkt->len - offset, n->outcompression);

		if(!len) {
			logger(DEBUG_TRAFFIC, LOG_ERR, "Error while compressing packet to %s (%s)", n->name, n->hostname);
		} else if(len < origpkt->len - offset) {
			outpkt.len = len + offset;
			origpkt = &outpkt;
			type |= PKT_COMPRESSED;
		}
	}

	/* If we have a direct metaconnection to n, and we can't use UDP, then
	   don't bother with SPTPS and just use a "plaintext" PACKET message.
	   We don't really care about end-to-end security since we're not
	   sending the message through any intermediate nodes. */
	if(is_neighbour(n) && origpkt->len > n->minmtu && path_tcp_data_allowed(n)) {
		send_tcppacket(n->connection, origpkt);
	} else {
		sptps_send_record(&n->sptps, type, DATA(origpkt) + offset, origpkt->len - offset);
	}
}

static void adapt_socket(const sockaddr_t *sa, size_t *sock) {
	/* Make sure we have a suitable socket for the chosen address */
	if(listen_socket[*sock].sa.sa.sa_family != sa->sa.sa_family) {
		for(int i = 0; i < listen_sockets; i++) {
			if(listen_socket[i].sa.sa.sa_family == sa->sa.sa_family) {
				*sock = i;
				break;
			}
		}
	}
}

static void choose_any_udp_address(const node_t *n, const sockaddr_t **sa, size_t *sock) {
	/* Latest guess */
	*sa = &n->address;
	*sock = n->sock;

	/* With UDPPull = no, only the address learned from the node's own packets (or its pin) is used:
	   no guesses. Until there is one, nothing is sent to it by UDP. */
	bool pull = node_knob(n, KNOB_UDP_PULL);

	if(!pull && n->address.sa.sa_family != AF_INET && n->address.sa.sa_family != AF_INET6) {
		*sa = NULL;
		return;
	}

	/* n->sock is where its last packet came in: that can be the other family */
	adapt_socket(*sa, sock);

	/* If the UDP address is confirmed or pinned, use it. */
	if(n->status.udp_confirmed || n->status.udp_pinned || !pull) {
		return;
	}

	/* Send every third packet to n->address; that could be set
	   to the node's reflexive UDP address discovered during key
	   exchange. */

	static int x = 0;

	/* While nothing was answered from where its own packet came from, that address has questions of its own */
	if(!n->udp_moved && ++x >= 3) {
		x = 0;
		return;
	}

	/* Otherwise, address are found in edges to this node.
	   So we pick a random edge and a random socket. */

	unsigned int i = 0;
	unsigned int j = prng(n->edge_tree.count);
	edge_t *candidate = NULL;

	for splay_each(edge_t, e, &n->edge_tree) {
		if(i++ == j) {
			candidate = e->reverse;
			break;
		}
	}

	if(candidate) {
		*sa = &candidate->address;
		*sock = prng(listen_sockets);
	}

	adapt_socket(*sa, sock);
}

/* PathOrder: an address of n in a family with a udp entry: its latest, else one its edges know */
static const sockaddr_t *path_udp_address(const node_t *n) {
	if(path_udp_allowed(n, n->address.sa.sa_family)) {
		return &n->address;
	}

	if(n->status.udp_pinned || !node_knob(n, KNOB_UDP_PULL)) {
		return NULL;
	}

	for splay_each(edge_t, e, &n->edge_tree) {
		if(e->reverse && path_udp_allowed(n, e->reverse->address.sa.sa_family)) {
			return &e->reverse->address;
		}
	}

	return NULL;
}

static void choose_udp_address(const node_t *n, const sockaddr_t **sa, size_t *sock) {
	/* PathOrder stage 2: a probe on one family, or the answer to one */
	if(path_tx_addr) {
		*sa = path_tx_addr;
		*sock = path_tx_sock;
		adapt_socket(*sa, sock);
		return;
	}

	choose_any_udp_address(n, sa, sock);

	/* PathOrder: never UDP to an address of a family without a udp entry */
	if(*sa && !path_udp_allowed(n, (*sa)->sa.sa_family)) {
		*sa = path_udp_address(n);

		if(*sa) {
			adapt_socket(*sa, sock);
		}
	}
}

static void choose_local_address(const node_t *n, const sockaddr_t **sa, size_t *sock) {
	*sa = NULL;

	/* Pick one of the edges from this node at random, then use its local address. */

	unsigned int i = 0;
	unsigned int j = prng(n->edge_tree.count);
	edge_t *candidate = NULL;

	for splay_each(edge_t, e, &n->edge_tree) {
		if(i++ == j) {
			candidate = e;
			break;
		}
	}

	if(candidate && candidate->local_address.sa.sa_family && path_udp_allowed(n, candidate->local_address.sa.sa_family)) {
		*sa = &candidate->local_address;
		*sock = prng(listen_sockets);
		adapt_socket(*sa, sock);
	}
}

static void send_udppacket(node_t *n, vpn_packet_t *origpkt) {
	if(!n->status.reachable) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Trying to send UDP packet to unreachable node %s (%s)", n->name, n->hostname);
		return;
	}

	if(n->status.sptps) {
		send_sptps_packet(n, origpkt);
		return;
	}

#ifdef DISABLE_LEGACY
	return;
#else
	vpn_packet_t pkt1, pkt2;
	vpn_packet_t *pkt[] = { &pkt1, &pkt2, &pkt1, &pkt2 };
	vpn_packet_t *inpkt = origpkt;
	int nextpkt = 0;
	vpn_packet_t *outpkt;
	int origlen = origpkt->len;
	size_t outlen;
	int origpriority = origpkt->priority;

	pkt1.offset = DEFAULT_PACKET_OFFSET;
	pkt2.offset = DEFAULT_PACKET_OFFSET;

	/* Make sure we have a valid key */

	if(!n->status.validkey) {
		logger(DEBUG_TRAFFIC, LOG_INFO,
		       "No valid key known yet for %s (%s), forwarding via TCP",
		       n->name, n->hostname);
		send_tcppacket(n->nexthop->connection, origpkt);
		return;
	}

	if(n->options & OPTION_PMTU_DISCOVERY && inpkt->len > n->minmtu && (DATA(inpkt)[12] | DATA(inpkt)[13])) {
		logger(DEBUG_TRAFFIC, LOG_INFO,
		       "Packet for %s (%s) larger than minimum MTU, forwarding via %s",
		       n->name, n->hostname, n != n->nexthop ? n->nexthop->name : "TCP");

		if(n != n->nexthop) {
			send_packet(n->nexthop, origpkt);
		} else {
			send_tcppacket(n->nexthop->connection, origpkt);
		}

		return;
	}

	/* Compress the packet */

	if(n->outcompression != COMPRESS_NONE) {
		outpkt = pkt[nextpkt++];
		outpkt->len = compress_packet(DATA(outpkt), MAXSIZE - outpkt->offset, DATA(inpkt), inpkt->len, n->outcompression);

		if(!outpkt->len) {
			logger(DEBUG_TRAFFIC, LOG_ERR, "Error while compressing packet to %s (%s)",
			       n->name, n->hostname);
			return;
		}

		inpkt = outpkt;
	}

	/* Add sequence number */

	seqno_t seqno = htonl(++(n->sent_seqno));
	memcpy(SEQNO(inpkt), &seqno, sizeof(seqno));
	inpkt->len += sizeof(seqno);

	/* Encrypt the packet */

	if(cipher_active(n->outcipher)) {
		outpkt = pkt[nextpkt++];
		outlen = MAXSIZE;

		if(!cipher_encrypt(n->outcipher, SEQNO(inpkt), inpkt->len, SEQNO(outpkt), &outlen, true)) {
			logger(DEBUG_TRAFFIC, LOG_ERR, "Error while encrypting packet to %s (%s)", n->name, n->hostname);
			goto end;
		}

		outpkt->len = outlen;
		inpkt = outpkt;
	}

	/* Add the message authentication code */

	if(digest_active(n->outdigest)) {
		if(!digest_create(n->outdigest, SEQNO(inpkt), inpkt->len, SEQNO(inpkt) + inpkt->len)) {
			logger(DEBUG_TRAFFIC, LOG_ERR, "Error while encrypting packet to %s (%s)", n->name, n->hostname);
			goto end;
		}

		inpkt->len += digest_length(n->outdigest);
	}

	/* Send the packet */

	const sockaddr_t *sa = NULL;
	size_t sock;

	if(n->status.send_locally) {
		choose_local_address(n, &sa, &sock);
	}

	if(!sa) {
		choose_udp_address(n, &sa, &sock);
	}

	if(!sa) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "No UDP address known for %s, not sending the packet by UDP", n->name);
		goto end;
	}

	if(priorityinheritance && origpriority != listen_socket[sock].priority) {
		listen_socket[sock].priority = origpriority;

		switch(sa->sa.sa_family) {
#if defined(IP_TOS)

		case AF_INET:
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "Setting IPv4 outgoing packet priority to %d", origpriority);

			if(setsockopt(listen_socket[sock].udp.fd, IPPROTO_IP, IP_TOS, (void *)&origpriority, sizeof(origpriority))) { /* SO_PRIORITY doesn't seem to work */
				logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "setsockopt", sockstrerror(sockerrno));
			}

			break;
#endif
#if defined(IPV6_TCLASS)

		case AF_INET6:
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "Setting IPv6 outgoing packet priority to %d", origpriority);

			if(setsockopt(listen_socket[sock].udp.fd, IPPROTO_IPV6, IPV6_TCLASS, (void *)&origpriority, sizeof(origpriority))) { /* SO_PRIORITY doesn't seem to work */
				logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "setsockopt", sockstrerror(sockerrno));
			}

			break;
#endif

		default:
			break;
		}
	}

	if(sendto(listen_socket[sock].udp.fd, (void *)SEQNO(inpkt), inpkt->len, 0, &sa->sa, SALEN(sa->sa)) < 0 && !sockwouldblock(sockerrno)) {
		if(sockmsgsize(sockerrno)) {
			reduce_mtu(n, origlen - 1);
		} else {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Error sending packet to %s (%s): %s", n->name, n->hostname, sockstrerror(sockerrno));
		}
	}

end:
	origpkt->len = origlen;
#endif
}

/* Another node is at sa now, where a probe to n would go: it stays here. Every probe comes by this place, whatever
   named its address: an edge, a pin, LocalDiscovery or PathOrder. Said once for an address. */
static bool probe_is_for_another(node_t *n, const sockaddr_t *sa) {
	const node_t *other = udp_address_taken(n, sa);

	if(!other) {
		if(!sockaddrcmp(sa, &n->udp_taken)) {
			memset(&n->udp_taken, 0, sizeof(n->udp_taken));
		}

		return false;
	}

	if(sockaddrcmp(sa, &n->udp_taken)) {
		char *hostname = sockaddr2hostname(sa);
		logger(DEBUG_ALWAYS, LOG_INFO, "Not probing %s at %s while %s answers there", n->name, hostname, other->name);
		free(hostname);
		n->udp_taken = *sa;
	}

	return true;
}

bool send_sptps_data(node_t *to, node_t *from, int type, const void *data, size_t len) {
	size_t origlen = len - SPTPS_DATAGRAM_OVERHEAD;
	node_t *relay = (to->via != myself && (type == PKT_PROBE || origlen <= to->via->minmtu)) ? to->via : to->nexthop;

	/* Our own data, and what we tell about its data, may take another node in between than the map says */
	if(from == myself && type != PKT_PROBE && type != SPTPS_HANDSHAKE) {
		node_t *over = relay_for(to, origlen);

		if(over) {
			relay = over;
		}
	}

	bool direct = from == myself && to == relay;
	bool relay_supported = (relay->options >> 24) >= 4;
	bool tcponly = (myself->options | relay->options) & OPTION_TCPONLY;

	/* DataOverTCP: our own data packets to a node we have a direct meta connection with go over that connection.
	   Only ours (from == myself) and only data: relayed packets and probes keep their path, so other pairs and the
	   UDP session with the node are untouched. */
	bool wish_tcp = from == myself && to->data_over_tcp && to->connection && to->nexthop == to && type != PKT_PROBE;

	/* DirectPath = tcp, or tcp,udp on a direct connection: our own data to it over TCP.
	   Local: packets we relay for others and the probes keep their own path. */
	if(from == myself && type != PKT_PROBE && direct_path_data_over_tcp(to)) {
		wish_tcp = true;
	}

	/* PathOrder: the list decides between UDP and TCP where it names them (see path_order_route) */
	bool udp_forced = false;

	switch(type == SPTPS_HANDSHAKE ? PATH_SEND_AS_IS : path_order_route(to, from, relay, type == PKT_PROBE, origlen, direct || relay_supported, tcponly, wish_tcp)) {
	case PATH_SEND_DROP:
		return true;

	case PATH_SEND_TCP:
		tcponly = true;
		break;

	case PATH_SEND_UDP:
		udp_forced = true;
		break;

	case PATH_SEND_AS_IS:
	default:
		tcponly = tcponly || wish_tcp;
		break;
	}

	/* Our own data for this node: how much of it arrives is counted for the pair, whatever way it takes */
	const bool counted = from == myself && type != PKT_PROBE && type != PKT_COUNT && type != SPTPS_HANDSHAKE;
	const uint32_t number = to->sptps.outseqno - 1;

	/* Send it via TCP if it is a handshake packet, TCPOnly is in use, this is a relay packet that the other node cannot understand, or this packet is larger than the MTU. */

	if(type == SPTPS_HANDSHAKE || tcponly || (!direct && !relay_supported) || (type != PKT_PROBE && origlen > relay->minmtu && !udp_forced)) {
		if(counted) {
			gettimeofday(&now, NULL);
			loss_pair_sent(to, to->nexthop, AF_UNSPEC, number);
		}

		if(type != SPTPS_HANDSHAKE && (to->nexthop->connection->options >> 24) >= 7) {
			const size_t buflen = len + sizeof(to->id) + sizeof(from->id);
			uint8_t *buf = alloca(buflen);
			uint8_t *buf_ptr = buf;
			memcpy(buf_ptr, &to->id, sizeof(to->id));
			buf_ptr += sizeof(to->id);
			memcpy(buf_ptr, &from->id, sizeof(from->id));
			buf_ptr += sizeof(from->id);
			memcpy(buf_ptr, data, len);
			logger(DEBUG_TRAFFIC, LOG_INFO, "Sending packet from %s (%s) to %s (%s) via %s (%s) (TCP)", from->name, from->hostname, to->name, to->hostname, to->nexthop->name, to->nexthop->hostname);
			return send_sptps_tcppacket(to->nexthop->connection, buf, buflen);
		}

		char *buf = alloca(B64_SIZE(len));
		b64encode_tinc(data, buf, len);

		/* If this is a handshake packet, use ANS_KEY instead of REQ_KEY, for two reasons:
		    - We don't want intermediate nodes to switch to UDP to relay these packets;
		    - ANS_KEY allows us to learn the reflexive UDP address. */
		if(type == SPTPS_HANDSHAKE) {
			to->incompression = myself->incompression;
			return send_request(to->nexthop->connection, "%d %s %s %s -1 -1 -1 %d", ANS_KEY, from->name, to->name, buf, to->incompression);
		} else {
			return send_request(to->nexthop->connection, "%d %s %s %d %s", REQ_KEY, from->name, to->name, SPTPS_PACKET, buf);
		}
	}

	size_t overhead = 0;

	if(relay_supported) {
		overhead += sizeof(to->id) + sizeof(from->id);
	}

	char *buf = alloca(len + overhead);
	char *buf_ptr = buf;

	if(relay_supported) {
		if(direct) {
			/* Inform the recipient that this packet was sent directly. */
			node_id_t nullid = {0};
			memcpy(buf_ptr, &nullid, sizeof(nullid));
			buf_ptr += sizeof(nullid);
		} else {
			memcpy(buf_ptr, &to->id, sizeof(to->id));
			buf_ptr += sizeof(to->id);
		}

		memcpy(buf_ptr, &from->id, sizeof(from->id));
		buf_ptr += sizeof(from->id);

	}

	/* TODO: if this copy turns out to be a performance concern, change sptps_send_record() to add some "pre-padding" to the buffer and use that instead */
	memcpy(buf_ptr, data, len);
	buf_ptr += len;

	const sockaddr_t *sa = NULL;
	size_t sock;

	if(relay->status.send_locally && !path_tx_addr) {
		choose_local_address(relay, &sa, &sock);
	}

	if(!sa) {
		choose_udp_address(relay, &sa, &sock);
	}

	if(!sa) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "No UDP address known for %s, not sending the packet from %s to %s by UDP", relay->name, from->name, to->name);
		return true;
	}

	if(type == PKT_PROBE && direct && !probe_reply && probe_is_for_another(to, sa)) {
		return true;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Sending packet from %s (%s) to %s (%s) via %s (%s) (UDP)", from->name, from->hostname, to->name, to->hostname, relay->name, relay->hostname);

	if(sendto(listen_socket[sock].udp.fd, buf, buf_ptr - buf, 0, &sa->sa, SALEN(sa->sa)) < 0) {
		if(sockwouldblock(sockerrno)) {
			/* It never left: that is no loss on the way */
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "Packet to %s (%s) dropped here: the system did not take it", relay->name, relay->hostname);
		} else if(sockmsgsize(sockerrno)) {
			reduce_mtu(relay, (int)origlen - 1);
		} else {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Error sending UDP SPTPS packet to %s (%s): %s", relay->name, relay->hostname, sockstrerror(sockerrno));
			return false;
		}

		return true;
	}

	if(counted) {
		gettimeofday(&now, NULL);
		loss_pair_sent(to, relay, sa->sa.sa_family, number);
	}

	/* Data for the neighbour itself, to where its probes go too */
	if(type != PKT_PROBE && to == relay && relay->status.udp_confirmed && !sockaddrcmp(sa, &relay->address)) {
		loss_way_t *way = loss_way(relay, sa->sa.sa_family);

		if(way) {
			way->sent++;
		}
	}

	return true;
}

bool receive_sptps_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	node_t *from = handle;

	if(type == SPTPS_HANDSHAKE) {
		if(!from->status.validkey) {
			from->status.validkey = true;
			from->status.waitingforkey = false;
			logger(DEBUG_META, LOG_INFO, "SPTPS key exchange with %s (%s) successful, cipher suite %s", from->name, from->hostname, sptps_cipher_suite_name(from->sptps.cipher_suite));
		}

		return true;
	}

	if(len > MTU) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Packet from %s (%s) larger than maximum supported size (%d > %d)", from->name, from->hostname, len, MTU);
		return false;
	}

	vpn_packet_t inpkt;
	inpkt.offset = DEFAULT_PACKET_OFFSET;
	inpkt.priority = 0;

	if(type == PKT_PROBE) {
		if(!from->status.udppacket) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Got SPTPS PROBE packet from %s (%s) via TCP", from->name, from->hostname);
			return false;
		}

		inpkt.len = len;
		memcpy(DATA(&inpkt), data, len);

		if(inpkt.len > from->maxrecentlen) {
			from->maxrecentlen = inpkt.len;
		}

		udp_probe_h(from, &inpkt, len);
		return true;
	}

	if(type == PKT_COUNT) {
		rx_data = true;         /* the sender counts it as data on this hop */
		gettimeofday(&now, NULL);       /* it can be as old as the packet before, and this measures a time */
		loss_pair_count_h(from, data, len);
		return true;
	}

	if(type & ~(PKT_COMPRESSED | PKT_MAC)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Unexpected SPTPS record type %d len %d from %s (%s)", type, len, from->name, from->hostname);
		return false;
	}

	rx_data = true;

	if(loss_pair_received(from) && from->status.validkey && from->sptps.outstate) {
		uint8_t record[LOSS_COUNT_SIZE];
		loss_pair_fill(from, record);
		sptps_send_record(&from->sptps, PKT_COUNT, record, sizeof(record));
	}

	/* Check if we have the headers we need */
	if(routing_mode != RMODE_ROUTER && !(type & PKT_MAC)) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "Received packet from %s (%s) without MAC header (maybe Mode is not set correctly)", from->name, from->hostname);
		return false;
	} else if(routing_mode == RMODE_ROUTER && (type & PKT_MAC)) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Received packet from %s (%s) with MAC header (maybe Mode is not set correctly)", from->name, from->hostname);
	}

	int offset = (type & PKT_MAC) ? 0 : 14;

	if(type & PKT_COMPRESSED) {
		length_t ulen = uncompress_packet(DATA(&inpkt) + offset, MAXSIZE - inpkt.offset - offset, (const uint8_t *)data, len, from->incompression);

		if(!ulen) {
			return false;
		} else {
			inpkt.len = ulen + offset;
		}

		if(inpkt.len > MAXSIZE) {
			abort();
		}
	} else {
		memcpy(DATA(&inpkt) + offset, data, len);
		inpkt.len = len + offset;
	}

	/* Generate the Ethernet packet type if necessary */
	if(offset) {
		switch(DATA(&inpkt)[14] >> 4) {
		case 4:
			DATA(&inpkt)[12] = 0x08;
			DATA(&inpkt)[13] = 0x00;
			break;

		case 6:
			DATA(&inpkt)[12] = 0x86;
			DATA(&inpkt)[13] = 0xDD;
			break;

		default:
			logger(DEBUG_TRAFFIC, LOG_ERR,
			       "Unknown IP version %d while reading packet from %s (%s)",
			       DATA(&inpkt)[14] >> 4, from->name, from->hostname);
			return false;
		}
	}

	if(from->status.udppacket && inpkt.len > from->maxrecentlen) {
		from->maxrecentlen = inpkt.len;
	}

	receive_packet(from, &inpkt);
	return true;
}

// This function tries to get SPTPS keys, if they aren't already known.
// This function makes no guarantees - it is up to the caller to check the node's state to figure out if the keys are available.
static void try_sptps(node_t *n) {
	if(n->status.validkey) {
		return;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "No valid key known yet for %s (%s)", n->name, n->hostname);

	/* How long to wait before we ask again. If our REQ_KEY crossed his, and his tincd does not know whose
	   request counts then (see req_key_ext_h()), each of us answers the other one and no key comes of it.
	   Were we both to ask again at the same moment, that would go on for ever. So the node whose name
	   comes second waits longer: the first one asks alone, and gets its answer. */
	const int timeout = strcmp(myself->name, n->name) < 0 ? 10 : 13;

	if(!n->status.waitingforkey) {
		send_req_key(n);
	} else if(n->last_req_key + timeout < now.tv_sec) {
		logger(DEBUG_ALWAYS, LOG_DEBUG, "No key from %s after %d seconds, restarting SPTPS", n->name, timeout);
		sptps_stop(&n->sptps);
		n->status.waitingforkey = false;
		send_req_key(n);
	} else if(req_key_way_changed(n)) {
		logger(DEBUG_ALWAYS, LOG_DEBUG, "No key from %s yet, and the way to it has changed: asking again", n->name);
		send_req_key(n);
	}

	return;
}

static void send_udp_probe_packet(node_t *n, size_t len) {
	if(n->direct_path == DIRECT_PATH_TCP || !path_udp_any(n)) {
		return; /* DirectPath = tcp or PathOrder without udp: no UDP to it, the keepalive probes included */
	}

	/* n's own packet named this address, and nothing was answered from there: one small question a second, of its own kind */
	const bool unproven = n->udp_moved && path_tx_addr && !sockaddrcmp(path_tx_addr, &n->address);

	if(unproven) {
		if(!may_ask_where_it_moved(n)) {
			return;
		}

		len = MIN_PROBE_SIZE;
	}

	vpn_packet_t packet;

	if(len > sizeof(packet.data)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Truncating probe length %lu to %s (%s)", (unsigned long)len, n->name, n->hostname);
		len = sizeof(packet.data);
	}

	len = MAX(len, MIN_PROBE_SIZE);
	packet.offset = DEFAULT_PACKET_OFFSET;
	memset(DATA(&packet), 0, 14);
	randomize(DATA(&packet) + 14, len - 14);
	DATA(&packet)[LOSS_MARK] = LOSS_ASKED;
	mark_question(n, DATA(&packet));

	if(quick_question) {
		DATA(&packet)[LINE_MARK + 3] |= QUICK_QUESTION;
	}

	if(unproven) {
		memcpy(DATA(&packet) + LINE_MARK, n->udp_moved_mark, sizeof(n->udp_moved_mark));
	}

	packet.len = len;
	packet.priority = 0;

	/* It says how much data went the way it goes itself: to the address it is meant for, or to the confirmed one */
	if(n->status.sptps && !quick_question && (path_tx_addr || (n->status.udp_confirmed && !n->status.send_locally))) {
		loss_fill_probe(n, path_tx_addr ? path_tx_addr->sa.sa_family : n->address.sa.sa_family, DATA(&packet));
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Sending UDP probe length %lu to %s (%s)", (unsigned long)len, n->name, n->hostname);

	send_udppacket(n, &packet);
}

/* PathOrder stage 2: a probe to n at sa, whatever n->address is */
void path_send_probe(node_t *n, const sockaddr_t *sa) {
	path_tx_addr = sa;
	path_tx_sock = path_udp_sock(n, sa);
	send_udp_probe_packet(n, MIN_PROBE_SIZE);
	path_tx_addr = NULL;
}

static void probe_at(node_t *n, const sockaddr_t *sa, size_t sock, size_t len) {
	if(sa->sa.sa_family == AF_INET || sa->sa.sa_family == AF_INET6) {
		path_tx_addr = sa;
		path_tx_sock = sock;
		send_udp_probe_packet(n, len);
		path_tx_addr = NULL;
	}
}

/* Ask n at the address we know, and at the one we were told if there is one: are you there, for packets of this size? */
void ask_moved_peer(node_t *n, const sockaddr_t *told, size_t len) {
	const sockaddr_t known = n->address;
	quick_question = true;
	probe_at(n, &known, n->sock, len);

	if(told && sockaddrcmp(told, &known)) {
		probe_at(n, told, path_udp_sock(n, told), len);
	}

	quick_question = false;
}

// This function tries to establish a UDP tunnel to a node so that packets can be sent.
// If a tunnel is already established, it makes sure it stays up.
// This function makes no guarantees - it is up to the caller to check the node's state to figure out if UDP is usable.
static void try_udp(node_t *n) {
	if(!udp_discovery) {
		return;
	}

	/* Send gratuitous probe replies to 1.1 nodes. */

	if((n->options >> 24) >= 3 && n->status.udp_confirmed) {
		struct timeval ping_tx_elapsed;
		timersub(&now, &n->udp_reply_sent, &ping_tx_elapsed);

		if(ping_tx_elapsed.tv_sec >= udp_discovery_keepalive_interval - 1) {
			n->udp_reply_sent = now;

			if(n->maxrecentlen) {
				vpn_packet_t pkt;
				pkt.len = n->maxrecentlen;
				pkt.offset = DEFAULT_PACKET_OFFSET;
				memset(DATA(&pkt), 0, 14);
				randomize(DATA(&pkt) + 14, MIN_PROBE_SIZE - 14);
				send_udp_probe_reply(n, &pkt, pkt.len);
				n->maxrecentlen = 0;
			}
		}
	}

	/* Probe request */

	struct timeval ping_tx_elapsed;
	timersub(&now, &n->udp_ping_sent, &ping_tx_elapsed);

	int interval = n->status.udp_confirmed
	               ? udp_discovery_keepalive_interval
	               : udp_discovery_interval;

	/* No answer to the last one: it got lost, or this way is dead. Ask every second until we know. */
	const bool missing = n->status.udp_confirmed && n->status.ping_sent;

	if(missing && interval > 1) {
		interval = 1;
	}

	if(ping_tx_elapsed.tv_sec >= interval) {
		if(!missing) {
			n->udp_silent = 0;
		} else if(!n->udp_silent++) {
			/* 0 if somebody wanted a probe at once (probe_udp(), neighbour_link.c) */
			n->udp_silent_since = timerisset(&n->udp_ping_sent) ? n->udp_ping_sent.tv_sec : now.tv_sec;
		} else if(n->udp_silent >= UDP_SILENT_PROBES && now.tv_sec - n->udp_silent_since >= UDP_SILENT_TIME) {
			udp_probe_timeout_handler(n);
		}

		gettimeofday(&now, NULL);
		n->udp_ping_sent = now; // a probe in flight
		n->status.ping_sent = true;
		send_udp_probe_packet(n, MIN_PROBE_SIZE);

		if(n->udp_moved) {
			const sockaddr_t there = n->address;
			probe_at(n, &there, n->sock, MIN_PROBE_SIZE);   /* the one above may go to another */
		}

		if(localdiscovery && !n->status.udp_confirmed && !n->status.udp_pinned && node_knob(n, KNOB_UDP_PULL) && n->prevedge) {
			n->status.send_locally = true;
			send_udp_probe_packet(n, MIN_PROBE_SIZE);
			n->status.send_locally = false;
		}
	}
}

static length_t choose_initial_maxmtu(node_t *n) {
#ifdef IP_MTU

	int sock = -1;

	const sockaddr_t *sa = NULL;
	size_t sockindex;
	choose_udp_address(n, &sa, &sockindex);

	if(!sa) {
		return MTU;
	}

	sock = socket(sa->sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

	if(sock < 0) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "Creating MTU assessment socket for %s (%s) failed: %s", n->name, n->hostname, sockstrerror(sockerrno));
		return MTU;
	}

	if(connect(sock, &sa->sa, SALEN(sa->sa))) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "Connecting MTU assessment socket for %s (%s) failed: %s", n->name, n->hostname, sockstrerror(sockerrno));
		closesocket(sock);
		return MTU;
	}

	int ip_mtu;
	socklen_t ip_mtu_len = sizeof(ip_mtu);

	if(getsockopt(sock, IPPROTO_IP, IP_MTU, (void *)&ip_mtu, &ip_mtu_len)) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "getsockopt(IP_MTU) on %s (%s) failed: %s", n->name, n->hostname, sockstrerror(sockerrno));
		closesocket(sock);
		return MTU;
	}

	closesocket(sock);

	if(ip_mtu < MINMTU) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "getsockopt(IP_MTU) on %s (%s) returned absurdly small value: %d", n->name, n->hostname, ip_mtu);
		return MTU;
	}

	/* getsockopt(IP_MTU) returns the MTU of the physical interface.
	   We need to remove various overheads to get to the tinc MTU. */
	length_t mtu = ip_mtu;
	mtu -= (sa->sa.sa_family == AF_INET6) ? sizeof(struct ip6_hdr) : sizeof(struct ip);
	mtu -= 8; /* UDP */

	if(n->status.sptps) {
		mtu -= SPTPS_DATAGRAM_OVERHEAD;

		if((n->options >> 24) >= 4) {
			mtu -= sizeof(node_id_t) + sizeof(node_id_t);
		}

#ifndef DISABLE_LEGACY
	} else {
		mtu -= digest_length(n->outdigest);

		/* Now it's tricky. We use CBC mode, so the length of the
		   encrypted payload must be a multiple of the blocksize. The
		   sequence number is also part of the encrypted payload, so we
		   must account for it after correcting for the blocksize.
		   Furthermore, the padding in the last block must be at least
		   1 byte. */

		length_t blocksize = cipher_blocksize(n->outcipher);

		if(blocksize > 1) {
			mtu /= blocksize;
			mtu *= blocksize;
			mtu--;
		}

		mtu -= 4; // seqno
#endif
	}

	if(mtu > MTU) {
		return MTU;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Using system-provided maximum tinc MTU for %s (%s): %hd", n->name, n->hostname, mtu);
	return mtu;

#else
	(void)n;
	return MTU;
#endif
}

/* This function tries to determines the MTU of a node.
   By calling this function repeatedly, n->minmtu will be progressively
   increased, and at some point, n->mtu will be fixed to n->minmtu.  If the MTU
   is already fixed, this function checks if it can be increased.
*/

static void try_mtu(node_t *n) {
	if(!(n->options & OPTION_PMTU_DISCOVERY)) {
		return;
	}

	if(udp_discovery && !n->status.udp_confirmed) {
		n->maxrecentlen = 0;
		n->mtuprobes = 0;
		n->minmtu = 0;
		n->maxmtu = MTU;
		return;
	}

	if(node_mtu_just_forgotten(n)) {
		return;
	}

	/* mtuprobes == 0..19: initial discovery, send bursts with 1 second interval, mtuprobes++
	   mtuprobes ==    20: fix MTU, and go to -1
	   mtuprobes ==    -1: send one maxmtu and one maxmtu+1 probe every pinginterval
	   mtuprobes ==-2..-3: send one maxmtu probe every second
	   mtuprobes ==    -4: maxmtu no longer valid, reset minmtu and maxmtu and go to 0 */

	struct timeval elapsed;
	timersub(&now, &n->mtu_ping_sent, &elapsed);

	if(n->mtuprobes >= 0) {
		if(n->mtuprobes != 0 && elapsed.tv_sec == 0 && elapsed.tv_usec < 333333) {
			return;
		}
	} else {
		if(n->mtuprobes < -1) {
			if(elapsed.tv_sec < 1) {
				return;
			}
		} else {
			if(elapsed.tv_sec < pinginterval) {
				return;
			}
		}
	}

	n->mtu_ping_sent = now;

	try_fix_mtu(n);

	if(n->mtuprobes < -3) {
		/* We lost three MTU probes, restart discovery */
		logger(DEBUG_TRAFFIC, LOG_INFO, "Decrease in PMTU to %s (%s) detected, restarting PMTU discovery", n->name, n->hostname);
		n->mtuprobes = 0;
		n->minmtu = 0;
		n->mtu_forget_due = false;
	}

	if(n->mtuprobes < 0) {
		/* After the initial discovery, we only send one maxmtu and one
		   maxmtu+1 probe to detect PMTU increases. */
		send_udp_probe_packet(n, n->maxmtu);

		if(n->mtuprobes == -1 && n->maxmtu + 1 < MTU) {
			send_udp_probe_packet(n, n->maxmtu + 1);
		}

		n->mtuprobes--;
	} else {
		/* Before initial discovery begins, set maxmtu to the most likely value.
		   If it's underestimated, we will correct it after initial discovery. */
		if(n->mtuprobes == 0) {
			n->maxmtu = choose_initial_maxmtu(n);
		}

		for(;;) {
			/* Decreasing the number of probes per cycle might make the algorithm react faster to lost packets,
			   but it will typically increase convergence time in the no-loss case. */
			const length_t probes_per_cycle = 8;

			/* This magic value was determined using math simulations.
			   It will result in a 1329-byte first probe, followed (if there was a reply) by a 1407-byte probe.
			   Since 1407 is just below the range of tinc MTUs over typical networks,
			   this fine-tuning allows tinc to cover a lot of ground very quickly.
			   This fine-tuning is only valid for maxmtu = MTU; if maxmtu is smaller,
			   then it's better to use a multiplier of 1. Indeed, this leads to an interesting scenario
			   if choose_initial_maxmtu() returns the actual MTU value - it will get confirmed with one single probe. */
			const float multiplier = (n->maxmtu == MTU) ? 0.97f : 1.0f;

			const float cycle_position = (float) probes_per_cycle - (float)(n->mtuprobes % probes_per_cycle) - 1.0f;
			const length_t minmtu = MAX(n->minmtu, MINMTU);
			const float interval = (float)(n->maxmtu - minmtu);

			length_t offset = 0;

			/* powf can be underflowed if n->maxmtu is less than 512 due to the minmtu MAX bound */
			if(interval > 0) {
				/* The core of the discovery algorithm is this exponential.
				        It produces very large probes early in the cycle, and then it very quickly decreases the probe size.
				        This reflects the fact that in the most difficult cases, we don't get any feedback for probes that
				        are too large, and therefore we need to concentrate on small offsets so that we can quickly converge
				        on the precise MTU as we are approaching it.
				        The last probe of the cycle is always 1 byte in size - this is to make sure we'll get at least one
				        reply per cycle so that we can make progress. */
				offset = lrintf(powf(interval, multiplier * cycle_position / (float)(probes_per_cycle - 1)));
			}

			length_t maxmtu = n->maxmtu;
			send_udp_probe_packet(n, minmtu + offset);

			/* If maxmtu changed, it means the probe was rejected by the system because it was too large.
			   In that case, we recalculate with the new maxmtu and try again. */
			if(n->mtuprobes < 0 || maxmtu == n->maxmtu) {
				break;
			}
		}

		if(n->mtuprobes >= 0) {
			n->mtuprobes++;
		}
	}
}

/* These functions try to establish a tunnel to a node (or its relay) so that
   packets can be sent (e.g. exchange keys).
   If a tunnel is already established, it tries to improve it (e.g. by trying
   to establish a UDP tunnel instead of TCP).  This function makes no
   guarantees - it is up to the caller to check the node's state to figure out
   if TCP and/or UDP is usable.  By calling this function repeatedly, the
   tunnel is gradually improved until we hit the wall imposed by the underlying
   network environment.  It is recommended to call this function every time a
   packet is sent (or intended to be sent) to a node, so that the tunnel keeps
   improving as packets flow, and then gracefully downgrades itself as it goes
   idle.
*/

static void try_tx_sptps(node_t *n, bool mtu) {
	n->path_state.wanted = now;     /* PathOrder: the order probes it while it has traffic */

	/* If n is a TCP-only neighbor, we'll only use "cleartext" PACKET
	   messages anyway, so there's no need for SPTPS at all. */

	if(tcponly_neighbour(n)) {
		return;
	}

	/* Otherwise, try to do SPTPS authentication with n if necessary. */

	try_sptps(n);

	/* DirectPath: maybe punch a direct TCP connection to it */
	direct_path_tick(n);

	/* Do we need to statically relay packets? */

	node_t *via = (n->via == myself) ? n->nexthop : n->via;

	/* If we do have a static relay, try everything with that one instead, if it supports relaying. */

	if(via != n) {
		if((via->options >> 24) < 4) {
			return;
		}

		try_tx(via, mtu);
		return;
	}

	/* Otherwise, try to establish UDP connectivity, unless DirectPath = tcp or PathOrder names no udp entry. */

	if(n->direct_path != DIRECT_PATH_TCP && path_udp_any(n)) {
		/* With PathOrder the order probes each family itself (path_order.c) */
		if(!path_engine_on(n)) {
			try_udp(n);
		}

		if(mtu) {
			try_mtu(n);
		}
	}

	/* If we don't have UDP connectivity (yet), we need to use a dynamic relay (nexthop)
	   while we try to establish direct connectivity. */

	if(!n->status.udp_confirmed && n != n->nexthop && (n->nexthop->options >> 24) >= 4) {
		try_tx(n->nexthop, mtu);
	}
}

static void try_tx_legacy(node_t *n, bool mtu) {
	/* Does he have our key? If not, send one. */

	if(!n->status.validkey_in) {
		send_ans_key(n);
	}

	/* Check if we already have a key, or request one. */

	if(!n->status.validkey) {
		if(n->last_req_key + 10 <= now.tv_sec) {
			send_req_key(n);
			n->last_req_key = now.tv_sec;
		}

		return;
	}

	try_udp(n);

	if(mtu) {
		try_mtu(n);
	}
}

/* UDPKeepalive: tinc sends UDP probes only while it sends a node data (try_tx), so an idle pair sends no UDP at
   all and a NAT on the way forgets the mapping; the first packet the other side sends then gets dropped. For each
   reachable node with UDPKeepalive set, act as if there were traffic once that many seconds passed without a probe.
   Called from the periodic handler (every 5 seconds), so the interval is rounded up to that. */
void udp_keepalive_all(void) {
	for splay_each(node_t, n, &node_tree) {
		if(n == myself || n->udp_keepalive <= 0 || !n->status.reachable) {
			continue;
		}

		struct timeval elapsed;

		timersub(&now, &n->udp_ping_sent, &elapsed);

		if(elapsed.tv_sec >= n->udp_keepalive) {
			logger(DEBUG_TRAFFIC, LOG_DEBUG, "UDPKeepalive: probing %s after %ld idle seconds", n->name, (long)elapsed.tv_sec);
			try_tx(n, false);
		}
	}
}

void try_tx(node_t *n, bool mtu) {
	if(!n->status.reachable) {
		return;
	}

	if(n->status.sptps) {
		try_tx_sptps(n, mtu);
	} else {
		try_tx_legacy(n, mtu);
	}
}

void send_packet(node_t *n, vpn_packet_t *packet) {
	// If it's for myself, write it to the tun/tap device.

	if(n == myself) {
		if(overwrite_mac) {
			memcpy(DATA(packet), mymac.x, ETH_ALEN);
			// Use an arbitrary fake source address.
			memcpy(DATA(packet) + ETH_ALEN, DATA(packet), ETH_ALEN);
			DATA(packet)[ETH_ALEN * 2 - 1] ^= 0xFF;
		}

		n->out_packets++;
		n->out_bytes += packet->len;
		devops.write(packet);
		return;
	}

	logger(DEBUG_TRAFFIC, LOG_ERR, "Sending packet of %d bytes to %s (%s)", packet->len, n->name, n->hostname);

	// If the node is not reachable, drop it.

	if(!n->status.reachable) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Node %s (%s) is not reachable", n->name, n->hostname);
		return;
	}

	// Keep track of packet statistics.

	n->out_packets++;
	n->out_bytes += packet->len;

	// Check if it should be sent as an SPTPS packet.

	if(n->status.sptps) {
		send_sptps_packet(n, packet);
		try_tx(n, true);
		return;
	}

	// Determine which node to actually send it to.

	node_t *via = (packet->priority == -1 || n->via == myself) ? n->nexthop : n->via;

	if(via != n) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Sending packet to %s via %s (%s)", n->name, via->name, n->via->hostname);
	}

	// Try to send via UDP, unless TCP is forced.

	if(packet->priority == -1 || ((myself->options | via->options) & OPTION_TCPONLY)) {
		if(!send_tcppacket(via->connection, packet)) {
			terminate_connection(via->connection, true);
		}

		return;
	}

	send_udppacket(via, packet);
	try_tx(via, true);
}

void broadcast_packet(const node_t *from, vpn_packet_t *packet) {
	// Always give ourself a copy of the packet.
	if(from != myself) {
		send_packet(myself, packet);
	}

	// In TunnelServer mode, do not forward broadcast packets.
	// The MST might not be valid and create loops.
	if(tunnelserver || broadcast_mode == BMODE_NONE) {
		return;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Broadcasting packet of %d bytes from %s (%s)",
	       packet->len, from->name, from->hostname);

	switch(broadcast_mode) {
	// In MST mode, broadcast packets travel via the Minimum Spanning Tree.
	// This guarantees all nodes receive the broadcast packet, and
	// usually distributes the sending of broadcast packets over all nodes.
	case BMODE_MST:
		for list_each(connection_t, c, &connection_list)
			if(c->edge && c->status.mst && c != from->nexthop->connection) {
				send_packet(c->node, packet);
			}

		break;

	// In direct mode, we send copies to each node we know of.
	// However, this only reaches nodes that can be reached in a single hop.
	// We don't have enough information to forward broadcast packets in this case.
	case BMODE_DIRECT:
		if(from != myself) {
			break;
		}

		for splay_each(node_t, n, &node_tree)
			if(n->status.reachable && n != myself && ((n->via == myself && n->nexthop == n) || n->via == n)) {
				send_packet(n, packet);
			}

		break;

	case BMODE_NONE:
	default:
		break;
	}
}

/* We got a packet from some IP address, but we don't know who sent it.  Try to
   verify the message authentication code against all active session keys.
   Since this is actually an expensive operation, we only do a full check once
   a minute, the rest of the time we only check against nodes for which we know
   an IP address that matches the one from the packet.  */

static node_t *try_harder(const sockaddr_t *from, const vpn_packet_t *pkt) {
	node_t *match = NULL;
	bool hard = false;
	static time_t last_hard_try = 0;

	for splay_each(node_t, n, &node_tree) {
		if(!n->status.reachable || n == myself) {
			continue;
		}

		if(!n->status.validkey_in && !(n->status.sptps && n->sptps.instate)) {
			continue;
		}

		bool soft = false;

		for splay_each(edge_t, e, &n->edge_tree) {
			if(!e->reverse) {
				continue;
			}

			if(!sockaddrcmp_noport(from, &e->reverse->address)) {
				soft = true;
				break;
			}
		}

		if(!soft) {
			if(last_hard_try == now.tv_sec) {
				continue;
			}

			hard = true;
		}

		if(!try_mac(n, pkt)) {
			continue;
		}

		match = n;
		break;
	}

	if(hard) {
		last_hard_try = now.tv_sec;
	}

	return match;
}

/* A packet for us, from an address we do not believe (yet). It can be from a relay that has confirmed our UDP address
   while we have not confirmed its own, say because our PathOrder starts with TCP. Such a relay goes on sending by UDP,
   so do not drop what it brings: the source's own SPTPS check decides. We learn nothing from the address.
   held is the node we suppose at that address, if any. Returns false if the packet is not accepted. */
static bool receive_from_unknown_relay(node_t *held, node_t *from, const sockaddr_t *addr, vpn_packet_t *pkt) {
	/* PathOrder: no UDP in a family without a udp entry, neither from the source nor from the one who brings it */
	if(!path_udp_allowed(from, addr->sa.sa_family) || (held && !path_udp_allowed(held, addr->sa.sa_family))) {
		return false;
	}

	if(!sptps_verify_datagram(&from->sptps, DATA(pkt), pkt->len - pkt->offset)) {
		return false;
	}

	pkt->len -= pkt->offset;

	/* As for any relayed packet: help the sender to reach us directly, and to find the MTU */
	send_udp_info(myself, from);

	rx_unknown_relay = true;
	rx_data = false;
	bool received = receive_udppacket(from, pkt);
	rx_unknown_relay = false;

	if(rx_data) {
		loss_received(held, addr);
	}

	if(received) {
		send_mtu_info(myself, from, MTU);
	}

	return true;
}

static void handle_incoming_vpn_packet(listen_socket_t *ls, vpn_packet_t *pkt, sockaddr_t *addr) {
	char *hostname;
	node_id_t nullid = {0};
	node_t *from, *to;
	bool direct = false;

	sockaddrunmap(addr); /* Some braindead IPv6 implementations do stupid things. */

	// Try to figure out who sent this packet.

	node_t *n = lookup_node_udp(addr);
	node_t *held = n;

	if(n && !n->status.udp_confirmed) {
		n = NULL;        // Don't believe it if we don't have confirmation yet.
	}

	if(!n) {
		// It might be from a 1.1 node, which might have a source ID in the packet.
		pkt->offset = 2 * sizeof(node_id_t);

		if(pkt->len >= pkt->offset) {
			from = lookup_node_id(SRCID(pkt));

			if(from && from->status.sptps && !memcmp(DSTID(pkt), &nullid, sizeof(nullid))) {
				if(sptps_verify_datagram(&from->sptps, DATA(pkt), pkt->len - 2 * sizeof(node_id_t))) {
					n = from;
				} else {
					goto skip_harder;
				}
			} else if(from && from != myself && from->status.sptps && !memcmp(DSTID(pkt), &myself->id, sizeof(myself->id))) {
				if(receive_from_unknown_relay(held, from, addr, pkt)) {
					return;
				}

				goto skip_harder;
			} else if(from) {
				// A packet to pass on: the lookup above can have found another node at the same address.
				n = lookup_node_udp_id(addr, SRCID(pkt));

				// We confirm an address only of a node that we have something for ourselves. Its probes will do here.
				if(!n && (to = lookup_node_id(DSTID(pkt))) && to != myself) {
					n = loss_heard_at(from, addr);
				}
			}
		}
	}

	if(!n) {
		pkt->offset = 0;
		n = try_harder(addr, pkt);
	}

skip_harder:

	if(!n) {
		if(debug_level >= DEBUG_TRAFFIC) {
			hostname = sockaddr2hostname(addr);
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Received UDP packet from unknown source %s", hostname);
			free(hostname);
		}

		return;
	}

	/* PathOrder: UDP from n in a family without a udp entry is ignored: no answer, no data */
	if(!path_udp_allowed(n, addr->sa.sa_family)) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Ignoring UDP packet from %s (%s): PathOrder names no udp entry of its address family", n->name, n->hostname);
		return;
	}

	pkt->offset = 0;

	if(n->status.sptps) {
		bool relay_enabled = (n->options >> 24) >= 4;

		if(relay_enabled) {
			pkt->offset = 2 * sizeof(node_id_t);

			if(pkt->offset > pkt->len) {
				logger(DEBUG_TRAFFIC, LOG_WARNING, "Got too short packet from %s (%s)", n->name, n->hostname);
				return;
			}

			pkt->len -= pkt->offset;
		}

		if(!relay_enabled || !memcmp(DSTID(pkt), &nullid, sizeof(nullid))) {
			direct = true;
			from = n;
			to = myself;
		} else {
			from = lookup_node_id(SRCID(pkt));
			to = lookup_node_id(DSTID(pkt));
		}

		if(!from || !to) {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Received UDP packet from %s (%s) with unknown source and/or destination ID", n->name, n->hostname);
			return;
		}

		if(!to->status.reachable) {
			/* This can happen in the form of a race condition
			   if the node just became unreachable. */
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot relay packet from %s (%s) because the destination, %s (%s), is unreachable", from->name, from->hostname, to->name, to->hostname);
			return;
		}

		if(own_packet_came_back(to, from)) {
			return;
		}

		/* The packet is supposed to come from the originator or its static relay
		   (i.e. with no dynamic relays in between).
		   If it did not, "help" the static relay by sending it UDP info.
		   Note that we only do this if we're the destination or the static relay;
		   otherwise every hop would initiate its own UDP info message, resulting in elevated chatter. */

		if(n != from->via && to->via == myself) {
			send_udp_info(myself, from);
		}

		/* If we're not the final recipient, relay the packet. */

		if(to != myself) {
			send_sptps_data(to, from, 0, DATA(pkt), pkt->len);
			try_tx(to, true);
			return;
		}
	} else {
		direct = true;
		from = n;
	}

	path_rx_addr = direct ? addr : NULL;
	rx_data = false;
	path_rx_sock = ls - listen_socket;
	rx_late_answer = false;
	const size_t came = pkt->len;
	bool received = receive_udppacket(from, pkt);
	path_rx_addr = NULL;

	if(rx_data && from->status.sptps) {
		loss_received(n, addr);
	}

	if(!received) {
		return;
	}

	/* It is genuine, unless it was a handshake record before there are keys: those are not verified
	   one by one. PathOrder's own packets to this address leave by the socket it reached. */
	if(direct && n->sptps.instate) {
		path_udp_came(n, addr, ls - listen_socket);
	}

	/* PathOrder: n->address may stay in another family than this packet's: so does its socket */
	if(!path_engine_on(n) || ls->sa.sa.sa_family == n->address.sa.sa_family) {
		n->sock = ls - listen_socket;
	}

	/* PathOrder: another family's address is kept for that family, n->address stays */
	if(direct && !rx_late_answer && sockaddrcmp(addr, &n->address) && path_udp_moves(n, addr)) {
		const sockaddr_t before = n->address;
		const bool known = before.sa.sa_family == AF_INET || before.sa.sa_family == AF_INET6;
		const length_t mtu = n->udp_moved ? n->udp_moved_mtu : n->minmtu;

		/* receive_udppacket() has checked its key and its number: a repeated one does not come so far.
		   A legacy node gets no question of its own, but PathOrder waits for its answer, too. Without PathOrder it
		   may be one that never answers, and it gets our data as ever. */
		if(update_node_udp_from(n, addr, KNOB_UDP_PASSIVE, "its own packet") && known && !sockaddrcmp(addr, &n->address)
		                && (n->status.sptps || path_engine_on(n))) {
			const int wait = node_moved_itself(n, &before, mtu, n->status.sptps && n->sptps.instate ? came : 0);

			if(!wait) {
				ask_where_it_moved(n);
			} else if(wait > 0) {
				timeout_add(&n->udp_moved_timer, ask_where_it_moved, n, &(struct timeval) {
					wait / 1000, wait % 1000 * 1000
				});
			} else {
				timeout_del(&n->udp_moved_timer);
			}
		}
	}

	/* If the packet went through a relay, help the sender find the appropriate MTU
	   through the relay path. */

	if(!direct) {
		send_mtu_info(myself, n, MTU);
	}
}

void handle_incoming_vpn_data(void *data, int flags) {
	(void)data;
	(void)flags;
	listen_socket_t *ls = data;

#ifdef HAVE_RECVMMSG
#define MAX_MSG 64
	static ssize_t num = MAX_MSG;
	static vpn_packet_t pkt[MAX_MSG];
	static sockaddr_t addr[MAX_MSG];
	static struct mmsghdr msg[MAX_MSG];
	static struct iovec iov[MAX_MSG];

	for(int i = 0; i < num; i++) {
		pkt[i].offset = 0;

		iov[i] = (struct iovec) {
			.iov_base = DATA(&pkt[i]),
			.iov_len = MAXSIZE,
		};

		msg[i].msg_hdr = (struct msghdr) {
			.msg_name = &addr[i].sa,
			.msg_namelen = sizeof(addr)[i],
			.msg_iov = &iov[i],
			.msg_iovlen = 1,
		};
	}

	num = recvmmsg(ls->udp.fd, msg, MAX_MSG, MSG_DONTWAIT, NULL);

	if(num < 0) {
		if(!sockwouldblock(sockerrno)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Receiving packet failed: %s", sockstrerror(sockerrno));
		}

		return;
	}

	for(int i = 0; i < num; i++) {
		pkt[i].len = msg[i].msg_len;

		if(pkt[i].len <= 0 || pkt[i].len > MAXSIZE) {
			continue;
		}

		handle_incoming_vpn_packet(ls, &pkt[i], &addr[i]);
	}

#else
	vpn_packet_t pkt;
	sockaddr_t addr = {0};
	socklen_t addrlen = sizeof(addr);

	pkt.offset = 0;
	ssize_t len = recvfrom(ls->udp.fd, (void *)DATA(&pkt), MAXSIZE, 0, &addr.sa, &addrlen);

	if(len <= 0 || (size_t)len > MAXSIZE) {
		if(!sockwouldblock(sockerrno)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Receiving packet failed: %s", sockstrerror(sockerrno));
		}

		return;
	}

	pkt.len = len;

	handle_incoming_vpn_packet(ls, &pkt, &addr);
#endif
}

void handle_device_data(void *data, int flags) {
	(void)data;
	(void)flags;
	vpn_packet_t packet;
	packet.offset = DEFAULT_PACKET_OFFSET;
	packet.priority = 0;
	static int errors = 0;

	if(devops.read(&packet)) {
		errors = 0;
		myself->in_packets++;
		myself->in_bytes += packet.len;
		route(myself, &packet);
	} else {
		sleep_millis(errors * 50);
		errors++;

		if(errors > 10) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Too many errors from %s, exiting!", device);
			event_exit();
		}
	}
}
