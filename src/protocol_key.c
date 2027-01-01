/*
    protocol_key.c -- handle the meta-protocol, key exchange
    Copyright (C) 1999-2005 Ivo Timmermans,
                  2000-2017 Guus Sliepen <guus@tinc-vpn.org>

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

#include "cipher.h"
#include "connection.h"
#include "crypto.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "protocol.h"
#include "route.h"
#include "sptps.h"
#include "tcp_holepunch.h"
#include "utils.h"
#include "compression.h"
#include "random.h"
#include "xalloc.h"

void send_key_changed(void) {
#ifndef DISABLE_LEGACY
	send_request(everyone, "%d %x %s", KEY_CHANGED, prng(UINT32_MAX), myself->name);

	/* Immediately send new keys to directly connected nodes to keep UDP mappings alive */

	for list_each(connection_t, c, &connection_list) {
		if(c->edge && c->node && c->node->status.reachable && !c->node->status.sptps) {
			send_ans_key(c->node);
		}
	}

#endif

	/* Force key exchange for connections using SPTPS */

	if(experimental) {
		for splay_each(node_t, n, &node_tree) {
			if(n->status.reachable && n->status.validkey && n->status.sptps) {
				/* Both ends renew the key, each by its own clock. If his turn was just before ours
				   the key is new enough, and packets with the one before may still be on their way:
				   another renewal now would make those unreadable. */
				if(sptps_has_old_key(&n->sptps)) {
					logger(DEBUG_PROTOCOL, LOG_DEBUG, "The key for %s (%s) was renewed a moment ago", n->name, n->hostname);
					continue;
				}

				/* Counts as a key request: while the renewal is under way, a packet that
				   cannot be decrypted must not restart the key exchange */
				n->last_req_key = now.tv_sec;
				sptps_force_kex(&n->sptps);
			}
		}
	}
}

bool key_changed_h(connection_t *c, const char *request) {
	char name[MAX_STRING_SIZE];
	node_t *n;

	if(sscanf(request, "%*d %*x " MAX_STRING, name) != 1) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s)", "KEY_CHANGED",
		       c->name, c->hostname);
		return false;
	}

	if(seen_request(request)) {
		return true;
	}

	n = lookup_node(name);

	if(!n) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) origin %s which does not exist",
		       "KEY_CHANGED", c->name, c->hostname, name);
		return true;
	}

	if(!n->status.sptps) {
		n->status.validkey = false;
		n->last_req_key = 0;
	}

	/* Tell the others */

	if(!tunnelserver) {
		forward_request(c, request);
	}

	return true;
}

static bool send_sptps_data_myself(void *handle, uint8_t type, const void *data, size_t len) {
	return send_sptps_data(handle, myself, type, data, len);
}

static bool send_initial_sptps_data(void *handle, uint8_t type, const void *data, size_t len) {
	(void)type;
	node_t *to = handle;
	to->sptps.send_data = send_sptps_data_myself;

	char *buf = alloca(B64_SIZE(len));
	b64encode_tinc(data, buf, len);

	return send_request(to->nexthop->connection, "%d %s %s %d %s", REQ_KEY, myself->name, to->name, REQ_KEY, buf);
}

/* He sent something that we could not use. Is it time to start a new key exchange?
   Not if the packet had the right key and only the replay window refused it: that is an old packet
   sent again, or one that comes after many lost ones, and the window moves on by itself. */
bool sptps_is_stuck(const node_t *from) {
	return !from->sptps.outside_window && from->last_req_key < now.tv_sec - 10;
}

/* The nodes that a request for n passes, as one number. Only to see if it is another way than before.
   If n is not on the map, there is no way, and its prevedge can be an edge that is gone. */
static uint32_t way_to(const node_t *n) {
	if(!n->status.reachable) {
		return 0;
	}

	uint32_t way = 2166136261U;

	while(n && n != myself && n->prevedge) {
		for(size_t i = 0; i < sizeof(n->id); i++) {
			way = (way ^ n->id.x[i]) * 16777619U;
		}

		n = n->prevedge->from;
	}

	return way;
}

/* We asked for a key and wait for the answer, but the map leads to that node another way now. Often the old
   way ended at a connection that was dead already, and took our request with it. Then nobody answers, so
   ask once more, over the new way: once for each time that the way changes. But the request can be well, with
   its answer under way: then a new one would only lose time. So wait for a sign of life first. Every step of
   the key exchange sets last_req_key. */
#define WAY_CHANGED_WAIT 2      /* seconds */

bool req_key_way_changed(const node_t *n) {
	return n->status.waitingforkey && n->sptps.initiator && now.tv_sec - n->last_req_key >= WAY_CHANGED_WAIT && n->asked_way != way_to(n);
}

bool send_req_key(node_t *to) {
	to->asked_way = way_to(to);

	if(to->status.sptps) {
		if(!node_read_ecdsa_public_key(to)) {
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "No Ed25519 key known for %s (%s)", to->name, to->hostname);
			send_request(to->nexthop->connection, "%d %s %s %d", REQ_KEY, myself->name, to->name, REQ_PUBKEY);
			return true;
		}

		const size_t labellen = 25 + strlen(myself->name) + strlen(to->name);
		char *label = alloca(labellen);
		snprintf(label, labellen, "tinc UDP key expansion %s %s", myself->name, to->name);

		sptps_stop(&to->sptps);
		to->status.validkey = false;
		loss_pair_reset(to);
		to->status.waitingforkey = true;
		to->last_req_key = now.tv_sec;
		to->incompression = myself->incompression;

		sptps_params_t params = {
			.handle = to,
			.initiator = true,
			.datagram = true,
			.preferred_suite = sptps_preferred_suite,
			.cipher_suites = sptps_cipher_suites,
			.mykey = myself->connection->ecdsa,
			.hiskey = to->ecdsa,
			.label = label,
			.labellen = SPTPS_LABEL_LEN,
			.send_data = send_initial_sptps_data,
			.receive_record = receive_sptps_record,
		};

		return sptps_start(&to->sptps, &params);
	}

	return send_request(to->nexthop->connection, "%d %s %s", REQ_KEY, myself->name, to->name);
}

/* Did we ask this node for a key, and is the answer still to come? Like everywhere else, a request that
   got no answer within 10 seconds no longer counts. */

static bool req_key_pending(const node_t *n) {
	return n->status.waitingforkey && n->sptps.initiator && n->sptps.state == SPTPS_KEX && !n->sptps.outstate
	       && n->last_req_key + 10 >= now.tv_sec;
}

/* We asked twice in a short time: the news about a node changed, so we dropped the first exchange and began
   another one. He answers both requests, and nothing in an answer says which one it belongs to. We took the
   first answer for the one to our second request; now that one comes, and starts at 0 again. The exchange
   cannot succeed any more, and there is no need to wait until sptps_is_stuck(): ask again now. That can
   happen again if more old answers are on their way, but not without a limit. */

#define STALE_ANSWERS_MAX 3
#define STALE_ANSWERS_TIME 10

static bool is_stale_answer(node_t *from, const uint8_t *data, size_t len) {
	const sptps_t *s = &from->sptps;
	uint32_t seqno;

	if(len < sizeof(seqno) || !from->status.waitingforkey || !s->initiator || s->state != SPTPS_SIG || s->instate || s->outstate) {
		return false;
	}

	memcpy(&seqno, data, sizeof(seqno));

	if(seqno) {
		return false;
	}

	if(now.tv_sec < from->stale_answer_since || now.tv_sec - from->stale_answer_since > STALE_ANSWERS_TIME) {
		from->stale_answer_since = now.tv_sec;
		from->stale_answers = 0;
	}

	return from->stale_answers < STALE_ANSWERS_MAX && ++from->stale_answers;
}

/* REQ_KEY is overloaded to allow arbitrary requests to be routed between two nodes. */

static bool req_key_ext_h(connection_t *c, const char *request, node_t *from, node_t *to, int reqno) {
	(void)c;

	if(reqno == SPTPS_PACKET && own_packet_came_back(to, from)) {
		return true;
	}

	/* If this is a SPTPS packet, see if sending UDP info helps.
	   Note that we only do this if we're the destination or the static relay;
	   otherwise every hop would initiate its own UDP info message, resulting in elevated chatter. */
	if((reqno == REQ_KEY || reqno == SPTPS_PACKET) && to->via == myself) {
		send_udp_info(myself, from);
	}

	if(reqno == SPTPS_PACKET) {
		/* This is a SPTPS data packet. */

		char buf[MAX_STRING_SIZE];
		size_t len = 0;

		if(sscanf(request, "%*d %*s %*s %*d " MAX_STRING, buf) == 1) {
			len = b64decode_tinc(buf, buf, strlen(buf));
		}

		if(!len) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s) to %s (%s): %s", "SPTPS_PACKET", from->name, from->hostname, to->name, to->hostname, "invalid SPTPS data");
			return true;
		}

		if(to != myself) {
			/* We don't just forward the request, because we want to use UDP if it's available. */
			if(forwarding_mode == FMODE_INTERNAL) {
				send_sptps_data(to, from, 0, buf, len);
				try_tx(to, true);
			}
		} else {
			/* The packet is for us */
			if(!sptps_receive_data(&from->sptps, buf, len)) {
				/* Uh-oh. It might be that the tunnel is stuck in some corrupted state,
				   so let's restart SPTPS in case that helps. But don't do that too often
				   to prevent storms. */
				if(sptps_is_stuck(from)) {
					logger(DEBUG_PROTOCOL, LOG_ERR, "Failed to decode TCP packet from %s (%s), restarting SPTPS", from->name, from->hostname);
					send_req_key(from);
				}

				return true;
			}

			send_mtu_info(myself, from, MTU);
		}

		return true;
	}

	/* Requests that are not SPTPS data packets are forwarded as-is. */

	if(to != myself) {
		return send_request(to->nexthop->connection, "%s", request);
	}

	/* The request is for us */

	switch(reqno) {
	case REQ_PUBKEY: {
		if(req_key_pending(from)) {
			/* Without our public key he drops our REQ_KEY: do not count on an answer to it, or we
			   would refuse the REQ_KEY he sends once he has the key. */
			sptps_stop(&from->sptps);
		}

		if(!node_read_ecdsa_public_key(from)) {
			/* Request their key *before* we send our key back. Otherwise the first SPTPS packet from them will get dropped. */
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "Preemptively requesting Ed25519 key for %s (%s)", from->name, from->hostname);
			send_request(from->nexthop->connection, "%d %s %s %d", REQ_KEY, myself->name, from->name, REQ_PUBKEY);
		}

		char *pubkey = ecdsa_get_base64_public_key(myself->connection->ecdsa);
		send_request(from->nexthop->connection, "%d %s %s %d %s", REQ_KEY, myself->name, from->name, ANS_PUBKEY, pubkey);
		free(pubkey);
		return true;
	}

	case ANS_PUBKEY: {
		if(node_read_ecdsa_public_key(from)) {
			logger(DEBUG_PROTOCOL, LOG_WARNING, "Got ANS_PUBKEY from %s (%s) even though we already have his pubkey", from->name, from->hostname);
			return true;
		}

		char pubkey[MAX_STRING_SIZE];

		if(sscanf(request, "%*d %*s %*s %*d " MAX_STRING, pubkey) == 1) {
			from->ecdsa = ecdsa_set_base64_public_key(pubkey);
		}

		if(!from->ecdsa) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): %s", "ANS_PUBKEY", from->name, from->hostname, "invalid pubkey");
			return true;
		}

		logger(DEBUG_PROTOCOL, LOG_INFO, "Learned Ed25519 public key from %s (%s)", from->name, from->hostname);
		append_config_file(from->name, "Ed25519PublicKey", pubkey);
		return true;
	}

	case REQ_KEY: {
		if(!node_read_ecdsa_public_key(from)) {
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "No Ed25519 key known for %s (%s)", from->name, from->hostname);
			send_request(from->nexthop->connection, "%d %s %s %d", REQ_KEY, myself->name, from->name, REQ_PUBKEY);
			return true;
		}

		if(req_key_pending(from) && strcmp(myself->name, from->name) < 0) {
			/* Our requests crossed. If both of us dropped our own session for the other one's, neither
			   would get an answer. So the request of the node whose name comes first counts, and that is
			   ours: he answers it. A tinc that does not know this rule answers it in any case. */
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "Got REQ_KEY from %s (%s), but ours goes first", from->name, from->hostname);
			return true;
		}

		if(from->sptps.label) {
			logger(DEBUG_ALWAYS, LOG_DEBUG, "Got REQ_KEY from %s while we already started a SPTPS session!", from->name);
		}

		char buf[MAX_STRING_SIZE];
		size_t len = 0;

		if(sscanf(request, "%*d %*s %*s %*d " MAX_STRING, buf) == 1) {
			len = b64decode_tinc(buf, buf, strlen(buf));
		}

		if(!len) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): %s", "REQ_SPTPS_START", from->name, from->hostname, "invalid SPTPS data");
			return true;
		}

		const size_t labellen = 25 + strlen(from->name) + strlen(myself->name);
		char *label = alloca(labellen);
		snprintf(label, labellen, "tinc UDP key expansion %s %s", from->name, myself->name);
		sptps_stop(&from->sptps);
		from->status.validkey = false;
		loss_pair_reset(from);
		from->status.waitingforkey = true;
		from->last_req_key = now.tv_sec;

		sptps_params_t params = {
			.handle = from,
			.initiator = false,
			.datagram = true,
			.preferred_suite = sptps_preferred_suite,
			.cipher_suites = sptps_cipher_suites,
			.mykey = myself->connection->ecdsa,
			.hiskey = from->ecdsa,
			.label = label,
			.labellen = SPTPS_LABEL_LEN,
			.send_data = send_sptps_data_myself,
			.receive_record = receive_sptps_record,
		};

		sptps_start(&from->sptps, &params);
		sptps_receive_data(&from->sptps, buf, len);
		send_mtu_info(myself, from, MTU);
		return true;
	}

	case REQ_TCP_PUNCH:
	case ANS_TCP_PUNCH:
		return tcp_punch_h(from, reqno, request);

	default:
		logger(DEBUG_ALWAYS, LOG_ERR, "Unknown extended REQ_KEY request from %s (%s): %s", from->name, from->hostname, request);
		return true;
	}
}

bool req_key_h(connection_t *c, const char *request) {
	char from_name[MAX_STRING_SIZE];
	char to_name[MAX_STRING_SIZE];
	node_t *from, *to;
	int reqno = 0;

	if(sscanf(request, "%*d " MAX_STRING " " MAX_STRING " %d", from_name, to_name, &reqno) < 2) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s)", "REQ_KEY", c->name,
		       c->hostname);
		return false;
	}

	if(!check_id(from_name) || !check_id(to_name)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): %s", "REQ_KEY", c->name, c->hostname, "invalid name");
		return false;
	}

	from = lookup_node(from_name);

	if(!from) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) origin %s which does not exist in our connection list",
		       "REQ_KEY", c->name, c->hostname, from_name);
		return true;
	}

	to = lookup_node(to_name);

	if(!to) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) destination %s which does not exist in our connection list",
		       "REQ_KEY", c->name, c->hostname, to_name);
		return true;
	}

	/* Check if this key request is for us */

	if(to == myself) {                      /* Yes */
		if(!from->status.reachable) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) origin %s which is not reachable",
			       "REQ_KEY", c->name, c->hostname, from_name);
			return true;
		}

		/* Is this an extended REQ_KEY message? */
		if(experimental && reqno) {
			return req_key_ext_h(c, request, from, to, reqno);
		}

		/* Right after a connection is made he can still take us for a node with the legacy protocol.
		   There is no legacy key for him: he asks again, with SPTPS, once he knows better. */
		if(from->status.sptps) {
			logger(DEBUG_PROTOCOL, LOG_WARNING, "Got legacy %s from %s (%s), but he uses SPTPS", "REQ_KEY", from->name, from->hostname);
			return true;
		}

		/* No, just send our key back */
		send_ans_key(from);
	} else {
		if(tunnelserver) {
			return true;
		}

		if(!to->status.reachable) {
			logger(DEBUG_PROTOCOL, LOG_WARNING, "Got %s from %s (%s) destination %s which is not reachable",
			       "REQ_KEY", c->name, c->hostname, to_name);
			return true;
		}

		/* Is this an extended REQ_KEY message? */
		if(experimental && reqno) {
			return req_key_ext_h(c, request, from, to, reqno);
		}

		send_request(to->nexthop->connection, "%s", request);
	}

	return true;
}

bool send_ans_key(node_t *to) {
	if(to->status.sptps) {
		abort();
	}

#ifdef DISABLE_LEGACY
	return false;
#else
	size_t keylen = myself->incipher ? cipher_keylength(myself->incipher) : 1;
	size_t keyhexlen = HEX_SIZE(keylen);
	char *key = alloca(keyhexlen);

	randomize(key, keylen);

	cipher_free(to->incipher);
	to->incipher = NULL;

	digest_free(to->indigest);
	to->indigest = NULL;

	if(myself->incipher) {
		to->incipher = cipher_alloc();

		if(!cipher_open_by_nid(to->incipher, cipher_get_nid(myself->incipher))) {
			abort();
		}

		if(!cipher_set_key(to->incipher, key, false)) {
			abort();
		}
	}

	if(myself->indigest) {
		to->indigest = digest_alloc();

		if(!digest_open_by_nid(to->indigest,
		                       digest_get_nid(myself->indigest),
		                       digest_length(myself->indigest))) {
			abort();
		}

		if(!digest_set_key(to->indigest, key, keylen)) {
			abort();
		}
	}

	to->incompression = myself->incompression;

	bin2hex(key, key, keylen);

	// Reset sequence number and late packet window
	to->received_seqno = 0;
	to->received = 0;

	if(replaywin) {
		memset(to->late, 0, replaywin);
	}

	to->status.validkey_in = true;

	bool sent = send_request(to->nexthop->connection, "%d %s %s %s %d %d %lu %d", ANS_KEY,
	                         myself->name, to->name, key,
	                         cipher_get_nid(to->incipher),
	                         digest_get_nid(to->indigest),
	                         (unsigned long)digest_length(to->indigest),
	                         to->incompression);

	memzero(key, keyhexlen);

	return sent;
#endif
}

bool ans_key_h(connection_t *c, const char *request) {
	char from_name[MAX_STRING_SIZE];
	char to_name[MAX_STRING_SIZE];
	char key[MAX_STRING_SIZE];
	char address[MAX_STRING_SIZE] = "";
	char port[MAX_STRING_SIZE] = "";
	int cipher, digest;
	unsigned long maclength;
	int compression;
	node_t *from, *to;

	if(sscanf(request, "%*d "MAX_STRING" "MAX_STRING" "MAX_STRING" %d %d %lu %d "MAX_STRING" "MAX_STRING,
	                from_name, to_name, key, &cipher, &digest, &maclength,
	                &compression, address, port) < 7) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s)", "ANS_KEY", c->name,
		       c->hostname);
		return false;
	}

	if(!check_id(from_name) || !check_id(to_name)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): %s", "ANS_KEY", c->name, c->hostname, "invalid name");
		return false;
	}

	from = lookup_node(from_name);

	if(!from) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) origin %s which does not exist in our connection list",
		       "ANS_KEY", c->name, c->hostname, from_name);
		return true;
	}

	to = lookup_node(to_name);

	if(!to) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got %s from %s (%s) destination %s which does not exist in our connection list",
		       "ANS_KEY", c->name, c->hostname, to_name);
		return true;
	}

	/* Forward it if necessary */

	if(to != myself) {
		if(tunnelserver) {
			return true;
		}

		if(!to->status.reachable) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Got %s from %s (%s) destination %s which is not reachable",
			       "ANS_KEY", c->name, c->hostname, to_name);
			return true;
		}

		/* A pinned UDP address is only valid for us, don't pass it on */
		if(!*address && from->address.sa.sa_family != AF_UNSPEC && !from->status.udp_pinned && to->minmtu) {
			char *address, *port;
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "Appending reflexive UDP address to ANS_KEY from %s to %s", from->name, to->name);
			sockaddr2str(&from->address, &address, &port);
			send_request(to->nexthop->connection, "%s %s %s", request, address, port);
			free(address);
			free(port);
			return true;
		}

		return send_request(to->nexthop->connection, "%s", request);
	}

	/* The answer is for us. When links come back, late news of the old ones can make its sender unreachable for a
	   moment, and then we have forgotten that it uses SPTPS. That is not the fault of the connection the answer came
	   by, so do not close it. We ask again when we need the key. */
	if(!from->status.reachable) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Got %s from %s (%s) origin %s which is not reachable",
		       "ANS_KEY", c->name, c->hostname, from_name);
		return true;
	}

	/* No legacy cipher: this is an SPTPS handshake */
	if(!from->status.sptps && cipher == -1) {
		logger(DEBUG_PROTOCOL, LOG_WARNING, "Got SPTPS %s from %s (%s), but we do not know that he uses SPTPS", "ANS_KEY", from->name, from->hostname);
		return true;
	}

#ifndef DISABLE_LEGACY
	/* Don't use key material until every check has passed. */
	cipher_free(from->outcipher);
	from->outcipher = NULL;

	digest_free(from->outdigest);
	from->outdigest = NULL;
#endif

	if(!from->status.sptps) {
		from->status.validkey = false;
	}

	switch(compression) {
	case COMPRESS_LZ4:
#ifdef HAVE_LZ4
		break;
#else
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses bogus compression level!", from->name, from->hostname);
		logger(DEBUG_ALWAYS, LOG_ERR, "LZ4 compression is unavailable on this node.");
		return true;
#endif

	case COMPRESS_LZO_HI:
	case COMPRESS_LZO_LO:
#ifdef HAVE_LZO
		break;
#else
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses bogus compression level!", from->name, from->hostname);
		logger(DEBUG_ALWAYS, LOG_ERR, "LZO compression is unavailable on this node.");
		return true;
#endif

	case COMPRESS_ZLIB_9:
	case COMPRESS_ZLIB_8:
	case COMPRESS_ZLIB_7:
	case COMPRESS_ZLIB_6:
	case COMPRESS_ZLIB_5:
	case COMPRESS_ZLIB_4:
	case COMPRESS_ZLIB_3:
	case COMPRESS_ZLIB_2:
	case COMPRESS_ZLIB_1:
#ifdef HAVE_ZLIB
		break;
#else
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses bogus compression level!", from->name, from->hostname);
		logger(DEBUG_ALWAYS, LOG_ERR, "ZLIB compression is unavailable on this node.");
		return true;
#endif

	case COMPRESS_NONE:
		break;

	default:
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses bogus compression level!", from->name, from->hostname);
		logger(DEBUG_ALWAYS, LOG_ERR, "Compression level %i is unrecognized by this node.", compression);
		return true;
	}

	from->outcompression = compression;

	/* SPTPS or old-style key exchange? */

	if(from->status.sptps) {
		const size_t buflen = strlen(key);
		uint8_t *buf = alloca(buflen);
		size_t len = b64decode_tinc(key, buf, buflen);

		if(!len || !sptps_receive_data(&from->sptps, buf, len)) {
			/* Uh-oh. It might be that the tunnel is stuck in some corrupted state,
			   so let's restart SPTPS in case that helps. But don't do that too often
			   to prevent storms.
			   Note that simply relying on handshake timeout is not enough, because
			   that doesn't apply to key regeneration. */
			if(sptps_is_stuck(from)) {
				logger(DEBUG_PROTOCOL, LOG_ERR, "Failed to decode handshake TCP packet from %s (%s), restarting SPTPS", from->name, from->hostname);
				send_req_key(from);
			} else if(len && is_stale_answer(from, buf, len)) {
				logger(DEBUG_PROTOCOL, LOG_INFO, "The answer we took from %s (%s) was one to an older request, asking again", from->name, from->hostname);
				send_req_key(from);
			}

			return true;
		}

		/* The key exchange is making progress: do not restart it for a packet that came too early */
		from->last_req_key = now.tv_sec;

		if(from->status.validkey) {
			if(*address && *port) {
				sockaddr_t sa = str2sockaddr(address, port);

				if(node_knob(from, KNOB_UDP_PULL) || (from->status.udp_pinned && from->udp_pin_port)) {
					logger(DEBUG_PROTOCOL, LOG_DEBUG, "Using reflexive UDP address from %s: %s port %s", from->name, address, port);
				}

				update_node_udp_from(from, &sa, KNOB_UDP_PULL, "a reflexive address");
			}
		}

		send_mtu_info(myself, from, MTU);

		return true;
	}

#ifdef DISABLE_LEGACY
	logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses legacy protocol!", from->name, from->hostname);
	return false;
#else
	/* Check and lookup cipher and digest algorithms */

	if(cipher) {
		from->outcipher = cipher_alloc();

		if(!cipher_open_by_nid(from->outcipher, cipher)) {
			cipher_free(from->outcipher);
			from->outcipher = NULL;
			logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses unknown cipher!", from->name, from->hostname);
			return false;
		}
	} else {
		from->outcipher = NULL;
	}

	if(digest) {
		from->outdigest = digest_alloc();

		if(!digest_open_by_nid(from->outdigest, digest, maclength)) {
			digest_free(from->outdigest);
			from->outdigest = NULL;
			logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses unknown digest!", from->name, from->hostname);
			return false;
		}
	} else {
		from->outdigest = NULL;
	}

	if(maclength != digest_length(from->outdigest)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses bogus MAC length!", from->name, from->hostname);
		return false;
	}

	/* Process key */

	size_t keylen = hex2bin(key, key, sizeof(key));

	if(keylen != (from->outcipher ? cipher_keylength(from->outcipher) : 1)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Node %s (%s) uses wrong keylength!", from->name, from->hostname);
		return true;
	}

	/* Update our copy of the origin's packet key */

	if(from->outcipher && !cipher_set_key(from->outcipher, key, true)) {
		return false;
	}

	if(from->outdigest && !digest_set_key(from->outdigest, key, keylen)) {
		return false;
	}

	from->status.validkey = true;
	from->sent_seqno = 0;

	if(*address && *port) {
		sockaddr_t sa = str2sockaddr(address, port);

		if(node_knob(from, KNOB_UDP_PULL) || (from->status.udp_pinned && from->udp_pin_port)) {
			logger(DEBUG_PROTOCOL, LOG_DEBUG, "Using reflexive UDP address from %s: %s port %s", from->name, address, port);
		}

		update_node_udp_from(from, &sa, KNOB_UDP_PULL, "a reflexive address");
	}

	return true;
#endif
}
