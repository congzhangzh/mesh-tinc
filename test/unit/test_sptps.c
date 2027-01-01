#include "unittest.h"
#include "../../src/ecdsagen.h"
#include "../../src/sptps.h"
#include "../../src/xalloc.h"

// A pair of datagram sessions, as tincd has for the data between two nodes. Every handshake record
// is written down, so the test decides when (and how often) the other end gets it.

#define MAX_RECORDS 64

typedef struct record_t {
	uint8_t data[256];
	size_t len;
} record_t;

typedef struct peer_t {
	sptps_t sptps;
	struct peer_t *other;
	ecdsa_t *key;

	record_t sent[MAX_RECORDS];     // the handshake records this end sent
	size_t nsent;
	size_t delivered;               // how many of them the other end got
	size_t keyed[2];                // where in sent[] the records under its last two keys begin

	record_t datagram;              // the last data record this end sent
	size_t received;                // data records this end got
	size_t exchanges;               // key exchanges this end completed
} peer_t;

static peer_t alice, bob;

static bool send_data(void *handle, uint8_t type, const void *data, size_t len) {
	peer_t *peer = handle;
	record_t *record = &peer->datagram;

	if(type == SPTPS_HANDSHAKE) {
		assert_true(peer->nsent < MAX_RECORDS);
		record = &peer->sent[peer->nsent++];
	}

	assert_true(len <= sizeof(record->data));
	memcpy(record->data, data, len);
	record->len = len;
	return true;
}

static bool receive_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	(void)data;
	(void)len;
	peer_t *peer = handle;

	if(type == SPTPS_HANDSHAKE) {
		peer->exchanges++;
	} else {
		peer->received++;
	}

	return true;
}

static void start(peer_t *peer, peer_t *other, bool initiator) {
	peer->other = other;

	sptps_params_t params = {
		.handle = peer,
		.initiator = initiator,
		.datagram = true,
		.mykey = peer->key,
		.hiskey = other->key,
		.label = "test",
		.send_data = send_data,
		.receive_record = receive_record,
	};

	assert_true(sptps_start(&peer->sptps, &params));
}

// The other end gets the next handshake record of peer, if there is one
static bool deliver(peer_t *peer) {
	if(peer->delivered == peer->nsent) {
		return false;
	}

	const record_t *record = &peer->sent[peer->delivered++];
	assert_true(sptps_receive_data(&peer->other->sptps, record->data, record->len));
	return true;
}

// count packets from peer arrive, with whatever keys the two ends have now
static void check_data(peer_t *peer, size_t count) {
	for(size_t i = 0; i < count; i++) {
		size_t received = peer->other->received;
		assert_true(sptps_send_record(&peer->sptps, 0, "data", 4));
		assert_true(sptps_receive_data(&peer->other->sptps, peer->datagram.data, peer->datagram.len));
		assert_int_equal(received + 1, peer->other->received);
	}
}

static size_t replays[SPTPS_ACK + 1];

// The other end gets everything it already got from peer once more, and must refuse it unchanged
static void replay(peer_t *peer) {
	sptps_t *s = &peer->other->sptps;

	for(size_t i = 0; i < peer->delivered; i++) {
		const sptps_t before = *s;
		const size_t nsent = peer->other->nsent;
		const size_t exchanges = peer->other->exchanges;
		const record_t *record = &peer->sent[i];

		assert_false(sptps_receive_data(s, record->data, record->len));

		assert_int_equal(before.state, s->state);
		assert_ptr_equal(before.incipher, s->incipher);
		assert_ptr_equal(before.next_incipher, s->next_incipher);
		assert_ptr_equal(before.old_incipher, s->old_incipher);
		assert_ptr_equal(before.outcipher, s->outcipher);
		assert_ptr_equal(before.key, s->key);
		assert_ptr_equal(before.mykex, s->mykex);
		assert_ptr_equal(before.hiskex, s->hiskex);
		assert_int_equal(before.outseqno, s->outseqno);
		assert_int_equal(nsent, peer->other->nsent);
		assert_int_equal(exchanges, peer->other->exchanges);

		if(i >= peer->keyed[0]) {
			replays[s->state]++;
		}
	}
}

// Both ends refuse every old handshake record, and data still goes both ways
static void check_replays(size_t packets) {
	check_data(&alice, packets);
	check_data(&bob, packets);
	replay(&alice);
	replay(&bob);
	check_data(&alice, 1);
	check_data(&bob, 1);
}

static void renew(bool alice_starts, bool bob_starts, bool alice_first, size_t packets) {
	const size_t exchanges = alice.exchanges;
	assert_int_equal(exchanges, bob.exchanges);

	for(peer_t *peer = &alice; peer; peer = peer == &alice ? &bob : NULL) {
		peer->keyed[0] = peer->keyed[1];
		peer->keyed[1] = peer->nsent;
	}

	if(alice_starts) {
		assert_true(sptps_force_kex(&alice.sptps));
	}

	if(bob_starts) {
		assert_true(sptps_force_kex(&bob.sptps));
	}

	check_replays(packets);

	peer_t *first = alice_first ? &alice : &bob;

	// One record at a time, so that each state is seen
	while(deliver(first) || deliver(first->other)) {
		check_replays(packets);
	}

	assert_int_equal(exchanges + 1, alice.exchanges);
	assert_int_equal(exchanges + 1, bob.exchanges);
}

static int setup(void **state) {
	(void)state;

	sptps_log = sptps_log_quiet;
	memset(&alice, 0, sizeof(alice));
	memset(&bob, 0, sizeof(bob));
	memset(replays, 0, sizeof(replays));
	alice.key = ecdsa_generate();
	bob.key = ecdsa_generate();
	assert_non_null(alice.key);
	assert_non_null(bob.key);

	start(&alice, &bob, true);
	start(&bob, &alice, false);

	while(deliver(&alice) || deliver(&bob));

	assert_int_equal(1, alice.exchanges);
	assert_int_equal(1, bob.exchanges);
	return 0;
}

static int teardown(void **state) {
	(void)state;
	sptps_stop(&alice.sptps);
	sptps_stop(&bob.sptps);
	ecdsa_free(alice.key);
	ecdsa_free(bob.key);
	return 0;
}

static void run_renewals(size_t packets) {
	for(int first = 0; first < 2; first++) {
		renew(true, false, first, packets);
		renew(false, true, first, packets);
		renew(true, true, first, packets);
	}

	// The records of the current key and the one before were tried in every state
	assert_true(replays[SPTPS_SECONDARY_KEX] > 0);
	assert_true(replays[SPTPS_KEX] > 0);
	assert_true(replays[SPTPS_SIG] > 0);
	assert_true(replays[SPTPS_ACK] > 0);
}

static void test_replayed_handshake_is_refused(void **state) {
	(void)state;
	run_renewals(1);
}

// More data than the replay window holds between any two handshake records
static void test_replayed_handshake_outside_window_is_refused(void **state) {
	(void)state;
	run_renewals(sptps_replaywin * 8 * 2);
}

// Data of the old and of the new key is accepted around the switch, but each packet only once
static void test_replayed_data_is_refused(void **state) {
	(void)state;

	assert_true(sptps_force_kex(&alice.sptps));
	record_t old[MAX_RECORDS];
	size_t count = 0;

	do {
		for(peer_t *peer = &alice; peer; peer = peer == &alice ? &bob : NULL) {
			check_data(peer, 1);
			assert_false(sptps_receive_data(&peer->other->sptps, peer->datagram.data, peer->datagram.len));

			if(peer == &alice) {
				assert_true(count < MAX_RECORDS);
				old[count++] = peer->datagram;
			}
		}
	} while(deliver(&alice) || deliver(&bob));

	for(size_t i = 0; i < count; i++) {
		assert_false(sptps_receive_data(&bob.sptps, old[i].data, old[i].len));
	}
}

// What tinc does with a packet from an address it does not believe yet: a look first, then it is taken in
static bool take(peer_t *peer) {
	const record_t *record = &peer->datagram;
	return sptps_verify_datagram(&peer->other->sptps, record->data, record->len)
	       && sptps_receive_data(&peer->other->sptps, record->data, record->len);
}

// After more lost packets than the replay window holds, the look must not refuse all that comes after them for ever
static void test_verify_after_many_lost(void **state) {
	(void)state;

	check_data(&alice, 1);
	const record_t old = alice.datagram;

	for(size_t i = 0; i < sptps_replaywin * 8 * 2; i++) {
		assert_true(sptps_send_record(&alice.sptps, 0, "data", 4));
	}

	const record_t late = alice.datagram;
	size_t refused = 0;

	do {
		assert_true(sptps_send_record(&alice.sptps, 0, "data", 4));

		// The same few packets are dropped as without the look
		if(!take(&alice)) {
			refused++;
			assert_true(refused <= sptps_replaywin / 4);
			continue;
		}

		break;
	} while(true);

	assert_int_equal(sptps_replaywin / 4, refused);

	for(size_t i = 0; i < 10; i++) {
		assert_true(sptps_send_record(&alice.sptps, 0, "data", 4));
		assert_true(take(&alice));
		// A replay and a changed packet are refused by the look alone
		assert_false(sptps_verify_datagram(&bob.sptps, alice.datagram.data, alice.datagram.len));
	}

	assert_true(sptps_verify_datagram(&bob.sptps, late.data, late.len));
	assert_false(sptps_verify_datagram(&bob.sptps, old.data, old.len));
	assert_true(sptps_send_record(&alice.sptps, 0, "data", 4));
	alice.datagram.data[alice.datagram.len - 1] ^= 1;
	assert_false(sptps_verify_datagram(&bob.sptps, alice.datagram.data, alice.datagram.len));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_replayed_handshake_is_refused, setup, teardown),
		cmocka_unit_test_setup_teardown(test_replayed_handshake_outside_window_is_refused, setup, teardown),
		cmocka_unit_test_setup_teardown(test_replayed_data_is_refused, setup, teardown),
		cmocka_unit_test_setup_teardown(test_verify_after_many_lost, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
