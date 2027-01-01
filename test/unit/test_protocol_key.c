#include "unittest.h"
#include "../../src/ecdsagen.h"
#include "../../src/event.h"
#include "../../src/net.h"
#include "../../src/node.h"
#include "../../src/protocol.h"
#include "../../src/sptps.h"
#include "../../src/utils.h"
#include "../../src/xalloc.h"

// We are "me", and the test plays the other node. What tincd sends to it ends up in sent[].

#define MAX_SENT 32

static char sent[MAX_SENT][MAX_STRING_SIZE];
static size_t nsent;

static node_t *peer;
static connection_t *conn;
static ecdsa_t *peer_key;
static sptps_t peer_sptps;
static char last_ans_key[MAX_STRING_SIZE];

typedef struct packet_t {
	char data[128];                 // as receive_tcppacket_sptps() gets it: both node IDs, then the datagram
	size_t len;
} packet_t;

static packet_t packet;                 // the last data packet the peer made

// NOLINTBEGIN(misc-use-internal-linkage)
bool __wrap_send_request(connection_t *c, const char *format, ...);

bool __wrap_send_request(connection_t *c, const char *format, ...) {
	if(c == everyone) {
		return true;
	}

	assert_ptr_equal(conn, c);
	assert_true(nsent < MAX_SENT);

	va_list ap;
	va_start(ap, format);
	vsnprintf(sent[nsent++], MAX_STRING_SIZE, format, ap);
	va_end(ap);
	return true;
}
// NOLINTEND(misc-use-internal-linkage)

// The KEX of a REQ_KEY that starts a session, or NULL if request is something else
static const char *req_key_data(const char *request) {
	static char data[MAX_STRING_SIZE];
	int type, reqno;

	if(sscanf(request, "%d %*s %*s %d " MAX_STRING, &type, &reqno, data) != 3 || type != REQ_KEY || reqno != REQ_KEY) {
		return NULL;
	}

	return data;
}

static size_t count_req_keys(void) {
	size_t count = 0;

	for(size_t i = 0; i < nsent; i++) {
		count += req_key_data(sent[i]) != NULL;
	}

	return count;
}

static bool peer_send(void *handle, uint8_t type, const void *data, size_t len) {
	(void)handle;
	char buf[MAX_STRING_SIZE];
	char request[MAX_STRING_SIZE];

	if(type != SPTPS_HANDSHAKE) {
		packet.len = 2 * sizeof(node_id_t) + len;
		assert_true(packet.len <= sizeof(packet.data));
		memcpy(packet.data, &myself->id, sizeof(node_id_t));
		memcpy(packet.data + sizeof(node_id_t), &peer->id, sizeof(node_id_t));
		memcpy(packet.data + 2 * sizeof(node_id_t), data, len);
		return true;
	}

	b64encode_tinc(data, buf, len);

	// Its first record starts the session
	if(peer_sptps.outseqno == 1) {
		snprintf(request, sizeof(request), "%d %s %s %d %s", REQ_KEY, peer->name, myself->name, REQ_KEY, buf);
		return req_key_h(conn, request);
	}

	snprintf(last_ans_key, sizeof(last_ans_key), "%d %s %s %s -1 -1 -1 0", ANS_KEY, peer->name, myself->name, buf);
	return ans_key_h(conn, last_ans_key);
}

static bool peer_receive(void *handle, uint8_t type, const void *data, uint16_t len) {
	(void)handle;
	(void)type;
	(void)data;
	(void)len;
	return true;
}

// The peer gets what we sent since *from
static void peer_gets_answers(size_t *from) {
	while(*from < nsent) {
		char data[MAX_STRING_SIZE];
		int type;
		assert_int_equal(2, sscanf(sent[(*from)++], "%d %*s %*s " MAX_STRING, &type, data));
		assert_int_equal(ANS_KEY, type);
		size_t len = b64decode_tinc(data, data, strlen(data));
		assert_true(sptps_receive_data(&peer_sptps, data, len));
	}
}

static int setup_peer(const char *name) {
	sptps_log = sptps_log_quiet;
	now.tv_sec = 1000;
	nsent = 0;
	experimental = true;

	myself = new_node("me");
	myself->nexthop = myself->via = myself;
	myself->status.reachable = true;
	myself->connection = new_connection();
	myself->connection->name = xstrdup("me");
	myself->connection->ecdsa = ecdsa_generate();
	node_add(myself);

	conn = new_connection();
	conn->name = xstrdup(name);
	conn->hostname = xstrdup("test");
	peer = new_node(name);
	peer->hostname = xstrdup("test");
	peer->connection = conn;
	peer->nexthop = peer->via = peer;
	peer->status.reachable = true;
	peer->status.sptps = true;
	peer->ecdsa = peer_key = ecdsa_generate();
	node_add(peer);
	return 0;
}

static int setup(void **state) {
	(void)state;
	return setup_peer("peer");
}

// Our name, "me", comes second
static int setup_first_peer(void **state) {
	(void)state;
	return setup_peer("first");
}

static int teardown(void **state) {
	(void)state;

	sptps_stop(&peer_sptps);
	free_connection(myself->connection);
	free_connection(conn);
	exit_nodes();
	myself = NULL;
	return 0;
}

static void peer_starts(void) {
	static const char label[] = "tinc UDP key expansion peer me";

	sptps_params_t params = {
		.initiator = true,
		.datagram = true,
		.mykey = peer_key,
		.hiskey = myself->connection->ecdsa,
		.label = label,
		.labellen = SPTPS_LABEL_LEN,
		.send_data = peer_send,
		.receive_record = peer_receive,
	};

	assert_true(sptps_start(&peer_sptps, &params));
}

// A handshake record that is refused restarts the key exchange, but not more than once in 10 s
static void test_refused_handshake_restarts_once_in_10_seconds(void **state) {
	(void)state;

	size_t seen = 0;
	peer_starts();
	peer_gets_answers(&seen);
	assert_true(peer->status.validkey);

	now.tv_sec += 3600;
	nsent = seen = 0;
	assert_true(sptps_force_kex(&peer_sptps));
	peer_gets_answers(&seen);
	assert_int_equal(0, count_req_keys());

	const time_t start = now.tv_sec;
	time_t restarted = start;
	size_t restarts = 0;

	for(; now.tv_sec < start + 60; now.tv_sec++) {
		for(int i = 0; i < 5; i++) {
			nsent = 0;
			assert_true(ans_key_h(conn, last_ans_key));

			if(count_req_keys()) {
				assert_int_equal(1, count_req_keys());
				assert_true(now.tv_sec > restarted + 10);
				restarted = now.tv_sec;
				restarts++;
			}
		}
	}

	assert_int_equal(5, restarts);
}

// Two renewals in a row would make packets unreadable that were sent before the first one
static void test_no_renewal_right_after_another(void **state) {
	(void)state;

	size_t seen = 0;
	peer_starts();
	peer_gets_answers(&seen);
	now.tv_sec += 3600;
	assert_true(sptps_force_kex(&peer_sptps));
	peer_gets_answers(&seen);
	assert_int_equal(SPTPS_SECONDARY_KEX, peer->sptps.state);

	send_key_changed();
	assert_int_equal(seen, nsent);
	assert_int_equal(SPTPS_SECONDARY_KEX, peer->sptps.state);

	peer->sptps.old_incipher_since -= SPTPS_OLD_KEY_TIME + 1;
	send_key_changed();
	assert_int_equal(seen + 1, nsent);
	peer_gets_answers(&seen);
	assert_int_equal(SPTPS_SECONDARY_KEX, peer->sptps.state);
	assert_int_equal(SPTPS_SECONDARY_KEX, peer_sptps.state);
	assert_true(sptps_has_old_key(&peer->sptps));
}

static void exchange_keys(void) {
	size_t seen = nsent;
	sptps_stop(&peer_sptps);
	peer_starts();
	peer_gets_answers(&seen);
	assert_true(peer->status.validkey);
}

static void peer_makes_packet(void) {
	assert_true(sptps_send_record(&peer_sptps, 0, "E", 1));
}

// We get a packet. True if it was good.
static bool arrives(const packet_t *p) {
	const uint64_t before = peer->in_packets;
	assert_true(receive_tcppacket_sptps(conn, p->data, p->len));
	return peer->in_packets == before + 1;
}

// After lost packets lost in a row, the packets that arrive are good again soon, with the same key.
// per_second: how fast they come.
static void check_gap(int lost, int per_second) {
	exchange_keys();

	for(int i = 0; i < 1000; i++) {
		peer_makes_packet();
		assert_true(arrives(&packet));
	}

	now.tv_sec += 60;
	nsent = 0;

	for(int i = 0; i < lost; i++) {
		peer_makes_packet();
	}

	const void *key = peer->sptps.incipher;
	int refused = 0;

	for(int i = 1; i <= 100; i++) {
		peer_makes_packet();

		if(!arrives(&packet)) {
			assert_int_equal(i - 1, refused);
			refused++;
		}

		now.tv_sec += i % per_second == 0;
	}

	// "Lots of them" in sptps_check_seqno(): a quarter of ReplayWindow
	assert_int_equal(lost < (int)sptps_replaywin * 8 ? 0 : sptps_replaywin / 4, refused);
	assert_int_equal(0, nsent);
	assert_ptr_equal(key, peer->sptps.incipher);
}

static void test_many_lost_packets_do_not_restart(void **state) {
	(void)state;
	const int window = (int)sptps_replaywin * 8;

	for(int per_second = 1; per_second <= 500; per_second += 499) {
		check_gap(window - 1, per_second);
		check_gap(window, per_second);
		check_gap(window + 1, per_second);
		check_gap(window * 10, per_second);
	}
}

static void test_replayed_packets_do_not_restart(void **state) {
	(void)state;
	exchange_keys();
	peer_makes_packet();
	const packet_t old = packet;
	assert_true(arrives(&old));

	// Within the window, and long after it
	for(int i = 0; i < 1000; i++) {
		peer_makes_packet();
		assert_true(arrives(&packet));
		now.tv_sec++;
		nsent = 0;
		assert_false(arrives(&old));
		assert_false(arrives(&packet));
		assert_int_equal(0, nsent);
	}
}

// What has the wrong key still restarts the key exchange, once in 10 s
static void test_packets_with_wrong_key_restart(void **state) {
	(void)state;
	exchange_keys();
	peer_makes_packet();
	packet_t bad = packet;
	bad.data[bad.len - 1] ^= 1;

	// A packet that the window refused just before does not change that
	assert_true(arrives(&packet));
	assert_false(arrives(&packet));

	nsent = 0;
	assert_false(arrives(&bad));
	assert_int_equal(0, count_req_keys());

	now.tv_sec += 11;
	assert_false(arrives(&bad));
	assert_int_equal(1, count_req_keys());

	for(int i = 0; i < 10; i++) {
		now.tv_sec++;
		assert_false(arrives(&bad));
		assert_int_equal(1, count_req_keys());
	}
}

// A peer that was restarted counts from 0 again, with a new key
static void test_restarted_peer_gets_new_key(void **state) {
	(void)state;
	exchange_keys();

	for(int i = 0; i < 1000; i++) {
		peer_makes_packet();
		assert_true(arrives(&packet));
	}

	const packet_t old = packet;

	for(int i = 0; i < 3; i++) {
		exchange_keys();
		peer_makes_packet();
		assert_true(arrives(&packet));
		assert_false(arrives(&old));
	}
}

// No answer comes: after how many seconds do we ask again? We have a packet for him all the time.
static time_t seconds_to_next_request(void) {
	const time_t start = now.tv_sec;
	const size_t before = count_req_keys();

	while(count_req_keys() == before) {
		assert_true(now.tv_sec < start + 60);
		now.tv_sec++;
		try_tx(peer, false);
	}

	return now.tv_sec - start;
}

// If both ask at the same moment for ever, with one that does not know whose request counts, no key comes of it
static void check_request_interval(time_t seconds) {
	try_tx(peer, false);
	assert_int_equal(1, count_req_keys());
	assert_int_equal(seconds, seconds_to_next_request());
	assert_int_equal(seconds, seconds_to_next_request());

	// The same after we answered a request of his, and he did not go on
	peer_starts();
	assert_int_equal(seconds, seconds_to_next_request());
}

static void test_first_name_asks_again_after_10_seconds(void **state) {
	(void)state;
	check_request_interval(11);
}

static void test_second_name_asks_again_after_13_seconds(void **state) {
	(void)state;
	check_request_interval(14);
}

// Just after a connection came back the other end can still take us for a node with the legacy protocol
static void test_legacy_request_of_sptps_node_is_ignored(void **state) {
	(void)state;
	char request[MAX_STRING_SIZE];
	snprintf(request, sizeof(request), "%d peer me", REQ_KEY);

	assert_true(req_key_h(conn, request));
	assert_int_equal(0, nsent);

	// Nor does it cost us the session we have
	exchange_keys();
	const void *key = peer->sptps.incipher;
	nsent = 0;
	assert_true(req_key_h(conn, request));
	assert_int_equal(0, nsent);
	assert_true(peer->status.validkey);
	assert_ptr_equal(key, peer->sptps.incipher);
	peer_makes_packet();
	assert_true(arrives(&packet));
}

static void test_legacy_request_of_legacy_node_is_answered(void **state) {
	(void)state;
	char request[MAX_STRING_SIZE];
	snprintf(request, sizeof(request), "%d peer me", REQ_KEY);
	peer->status.sptps = false;

	assert_true(req_key_h(conn, request));
#ifdef DISABLE_LEGACY
	assert_int_equal(0, nsent);
#else
	int type;
	assert_int_equal(1, nsent);
	assert_int_equal(1, sscanf(sent[0], "%d me peer ", &type));
	assert_int_equal(ANS_KEY, type);
#endif
}

// What graph() does to a node that became unreachable
static void peer_unreachable(void) {
	sptps_stop(&peer->sptps);
	memset(&peer->status, 0, sizeof(peer->status));
	peer->options = 0;
	peer->last_req_key = 0;
}

// Late news of old links can take a node away for a moment, just when its answer comes. That is no reason to
// close the connection it came by.
static void test_answer_of_unreachable_node_is_ignored(void **state) {
	(void)state;
	exchange_keys();
	peer_unreachable();
	nsent = 0;

	assert_true(ans_key_h(conn, last_ans_key));
	assert_int_equal(0, nsent);
	assert_false(peer->status.validkey);

	// He is back: we ask again at once
	peer->status.reachable = true;
	peer->status.sptps = true;
	try_tx(peer, false);
	assert_int_equal(1, count_req_keys());

	// And a new exchange works. It is his here, so ours has to be too old to go first.
	now.tv_sec += 11;
	exchange_keys();
	peer_makes_packet();
	assert_true(arrives(&packet));
}

// The same if we do not know (yet) that he uses SPTPS
static void test_sptps_answer_of_legacy_node_is_ignored(void **state) {
	(void)state;
	exchange_keys();
	peer_unreachable();
	peer->status.reachable = true;
	nsent = 0;

	assert_true(ans_key_h(conn, last_ans_key));
	assert_int_equal(0, nsent);
	assert_false(peer->status.validkey);
}

// The peer answers the KEX of our nth request with a new session, as tincd does. Its answer is not delivered yet.
static bool keep_answer(void *handle, uint8_t type, const void *data, size_t len) {
	char buf[MAX_STRING_SIZE];
	assert_int_equal(SPTPS_HANDSHAKE, type);
	b64encode_tinc(data, buf, len);
	snprintf(handle, MAX_STRING_SIZE, "%d %s %s %s -1 -1 -1 0", ANS_KEY, peer->name, myself->name, buf);
	return true;
}

static void peer_answers(size_t request, char *answer) {
	static const char label[] = "tinc UDP key expansion me peer";
	char data[MAX_STRING_SIZE];

	sptps_params_t params = {
		.handle = answer,
		.datagram = true,
		.mykey = peer_key,
		.hiskey = myself->connection->ecdsa,
		.label = label,
		.labellen = SPTPS_LABEL_LEN,
		.send_data = keep_answer,
		.receive_record = peer_receive,
	};

	const char *kex = req_key_data(sent[request]);
	assert_non_null(kex);
	size_t len = b64decode_tinc(kex, data, strlen(kex));
	sptps_stop(&peer_sptps);
	assert_true(sptps_start(&peer_sptps, &params));
	assert_true(sptps_receive_data(&peer_sptps, data, len));
}

static void reachable_again(void) {
	peer_unreachable();
	peer->status.reachable = true;
	peer->status.sptps = true;
	try_tx(peer, false);
}

// The news about a node changed count - 1 times just after we asked it for a key, and each time we asked again.
// The answers come in the order of the requests.
static void check_stale_answers(size_t count) {
	char answers[8][MAX_STRING_SIZE];
	assert_true(count <= 8);

	for(size_t i = 0; i < count; i++) {
		reachable_again();
		assert_int_equal(i + 1, nsent);
		peer_answers(i, answers[i]);
	}

	// Every request that is answered adds one answer to the end of the line
	for(size_t i = 0; i < count; i++) {
		const size_t before = nsent;
		assert_true(ans_key_h(conn, answers[i]));

		if(nsent > before && req_key_data(sent[nsent - 1])) {
			assert_true(count < 8);
			peer_answers(nsent - 1, answers[count++]);
		}
	}

	// The last answer was the right one: our SIG is good, and so is his
	char data[MAX_STRING_SIZE];
	int type;
	assert_int_equal(2, sscanf(sent[nsent - 1], "%d %*s %*s " MAX_STRING, &type, data));
	assert_int_equal(ANS_KEY, type);
	size_t len = b64decode_tinc(data, data, strlen(data));
	assert_true(sptps_receive_data(&peer_sptps, data, len));
	assert_true(ans_key_h(conn, answers[count - 1]));
	assert_true(peer->status.validkey);
}

static void test_answer_to_older_request(void **state) {
	(void)state;

	// No older request: nobody asks twice
	check_stale_answers(1);
	assert_int_equal(1, count_req_keys());

	nsent = 0;
	check_stale_answers(2);
	assert_int_equal(3, count_req_keys());

	now.tv_sec += 60;
	nsent = 0;
	check_stale_answers(3);
}

// Somebody who sends us one first answer after the other does not make us ask without end
static void test_stale_answers_have_a_limit(void **state) {
	(void)state;
	char answer[MAX_STRING_SIZE];
	reachable_again();
	peer_answers(0, answer);
	const time_t start = now.tv_sec;

	for(; now.tv_sec < start + 10; now.tv_sec++) {
		for(int i = 0; i < 20; i++) {
			assert_true(ans_key_h(conn, answer));
			size_t kept = 0;

			// Only the requests count here; the test's list must not run full
			for(size_t j = 0; j < nsent; j++) {
				if(req_key_data(sent[j])) {
					memmove(sent[kept++], sent[j], MAX_STRING_SIZE);
				}
			}

			nsent = kept;
		}
	}

	assert_int_equal(1 + 3, count_req_keys());
}

static void test_bad_legacy_answer_is_refused(void **state) {
	(void)state;
	char request[MAX_STRING_SIZE];
	snprintf(request, sizeof(request), "%d peer me 00 99999 0 0 0", ANS_KEY);
	peer->status.sptps = false;

	assert_false(ans_key_h(conn, request));
	assert_false(peer->status.validkey);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_refused_handshake_restarts_once_in_10_seconds, setup, teardown),
		cmocka_unit_test_setup_teardown(test_no_renewal_right_after_another, setup, teardown),
		cmocka_unit_test_setup_teardown(test_many_lost_packets_do_not_restart, setup, teardown),
		cmocka_unit_test_setup_teardown(test_replayed_packets_do_not_restart, setup, teardown),
		cmocka_unit_test_setup_teardown(test_packets_with_wrong_key_restart, setup, teardown),
		cmocka_unit_test_setup_teardown(test_restarted_peer_gets_new_key, setup, teardown),
		cmocka_unit_test_setup_teardown(test_first_name_asks_again_after_10_seconds, setup, teardown),
		cmocka_unit_test_setup_teardown(test_second_name_asks_again_after_13_seconds, setup_first_peer, teardown),
		cmocka_unit_test_setup_teardown(test_legacy_request_of_sptps_node_is_ignored, setup, teardown),
		cmocka_unit_test_setup_teardown(test_legacy_request_of_legacy_node_is_answered, setup, teardown),
		cmocka_unit_test_setup_teardown(test_answer_of_unreachable_node_is_ignored, setup, teardown),
		cmocka_unit_test_setup_teardown(test_sptps_answer_of_legacy_node_is_ignored, setup, teardown),
		cmocka_unit_test_setup_teardown(test_answer_to_older_request, setup, teardown),
		cmocka_unit_test_setup_teardown(test_stale_answers_have_a_limit, setup, teardown),
		cmocka_unit_test_setup_teardown(test_bad_legacy_answer_is_refused, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
