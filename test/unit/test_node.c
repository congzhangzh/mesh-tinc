#include "unittest.h"
#include "../../src/net.h"
#include "../../src/netutl.h"
#include "../../src/node.h"
#include "../../src/xalloc.h"

static node_t *make_node(const char *name, const char *address, const char *port, bool confirmed) {
	node_t *node = new_node(name);
	node->status.reachable = true;
	node_add(node);

	sockaddr_t sa = str2sockaddr(address, port);
	update_node_udp(node, &sa);
	node->status.udp_confirmed = confirmed;
	return node;
}

static int setup(void **state) {
	(void)state;
	myself = new_node("myself");
	node_add(myself);
	return 0;
}

static int teardown(void **state) {
	(void)state;
	exit_nodes();
	myself = NULL;
	return 0;
}

/* Two nodes behind one NAT: we know the address of mac, and only suppose that laptop has it too.
   Others are in the tree as well, because the node that a lookup finds depends on its shape. */
static void check_shared_address(bool mac_first) {
	const char *addr = "192.0.2.1", *port = "55333";
	node_t *mac = NULL, *laptop = NULL;

	make_node("below", "192.0.2.1", "24578", true);
	make_node("above", "203.0.113.1", "55333", true);

	if(mac_first) {
		mac = make_node("mac", addr, port, true);
		laptop = make_node("laptop", addr, port, false);
	} else {
		laptop = make_node("laptop", addr, port, false);
		mac = make_node("mac", addr, port, true);
	}

	sockaddr_t shared = str2sockaddr(addr, port);
	sockaddr_t others[] = {shared, str2sockaddr("192.0.2.1", "24578"), str2sockaddr("203.0.113.1", "55333")};

	/* The address alone does not tell them apart. The one put in last is found first. */
	assert_ptr_equal(mac_first ? laptop : mac, lookup_node_udp(&shared));

	for(int i = 0; i < 12; i++) {
		node_t *found = lookup_node_udp(&shared);
		assert_true(found == mac || found == laptop);

		/* With the id it is always the right one, whatever was looked up before */
		assert_ptr_equal(mac, lookup_node_udp_id(&shared, &mac->id));
		assert_null(lookup_node_udp_id(&shared, &laptop->id));

		assert_non_null(lookup_node_udp(&others[i % 3]));
	}
}

static void test_shared_address_confirmed_first(void **state) {
	(void)state;
	check_shared_address(true);
}

static void test_shared_address_confirmed_last(void **state) {
	(void)state;
	check_shared_address(false);
}

static void test_lookup_by_id_needs_the_exact_address(void **state) {
	(void)state;

	node_t *mac = make_node("mac", "192.0.2.1", "55333", true);
	sockaddr_t right = str2sockaddr("192.0.2.1", "55333");
	sockaddr_t port = str2sockaddr("192.0.2.1", "55334");
	sockaddr_t host = str2sockaddr("192.0.2.2", "55333");
	sockaddr_t family = str2sockaddr("2001:db8::1", "55333");
	node_id_t unknown = {.x = {1, 2, 3, 4, 5, 6}};

	assert_ptr_equal(mac, lookup_node_udp_id(&right, &mac->id));
	assert_null(lookup_node_udp_id(&port, &mac->id));
	assert_null(lookup_node_udp_id(&host, &mac->id));
	assert_null(lookup_node_udp_id(&family, &mac->id));
	assert_null(lookup_node_udp_id(&right, &unknown));
	assert_null(lookup_node_udp_id(&right, &myself->id));

	/* A new address has to be confirmed again */
	update_node_udp(mac, &port);
	assert_null(lookup_node_udp_id(&right, &mac->id));
	assert_null(lookup_node_udp_id(&port, &mac->id));
}

/* What every tinc sends back: the question itself, with another type and a length */
static void answer_to(const node_t *n, bool asked, uint8_t answer[MIN_PROBE_SIZE]) {
	memset(answer, 0, MIN_PROBE_SIZE);
	memset(answer + LINE_MARK, 0xA5, sizeof(n->line_mark));         /* random, where there is no mark */

	if(asked) {
		answer[LOSS_MARK] = LOSS_ASKED;
		mark_question(n, answer);
	}
}

static void test_only_answers_of_this_line_count(void **state) {
	(void)state;
	uint8_t before[MIN_PROBE_SIZE], one[MIN_PROBE_SIZE], two[MIN_PROBE_SIZE], unasked[MIN_PROBE_SIZE];
	node_t *n = make_node("mac", "192.0.2.1", "655", true);
	now.tv_sec = 1000000;

	answer_to(n, true, before);
	answer_to(n, false, unasked);
	assert_true(answer_is_of_this_line(n, before, sizeof(before)));
	assert_true(answer_is_of_this_line(n, unasked, sizeof(unasked)));

	new_line_mark(n);
	answer_to(n, true, one);
	assert_false(answer_is_of_this_line(n, before, sizeof(before)));
	assert_false(answer_is_of_this_line(n, unasked, sizeof(unasked)));
	assert_true(answer_is_of_this_line(n, one, sizeof(one)));
	assert_false(answer_is_of_this_line(n, one, LINE_MARK + 3));    /* cut off in the mark */

	/* Another change: the mark of the one before counts no more */
	new_line_mark(n);
	answer_to(n, true, two);
	assert_false(answer_is_of_this_line(n, one, sizeof(one)));

	/* However long it takes until the first answer, nothing else counts before that */
	now.tv_sec += 10 * LINE_MARK_TIME;
	assert_false(answer_is_of_this_line(n, unasked, sizeof(unasked)));
	assert_true(answer_is_of_this_line(n, two, sizeof(two)));
	now.tv_sec += LINE_MARK_TIME - 1;
	assert_false(answer_is_of_this_line(n, unasked, sizeof(unasked)));
	now.tv_sec += 1;
	assert_true(answer_is_of_this_line(n, unasked, sizeof(unasked)));
	assert_true(answer_is_of_this_line(n, before, sizeof(before)));
}

static void test_forgotten_size(void **state) {
	(void)state;
	uint8_t asked[MIN_PROBE_SIZE], unasked[MIN_PROBE_SIZE], old[MIN_PROBE_SIZE];
	node_t *n = make_node("mac", "192.0.2.1", "655", true);
	now.tv_sec = 1000000;
	now.tv_usec = 0;

	/* As long as nothing was forgotten, what the others tell by themselves counts as ever */
	n->minmtu = n->maxmtu = 1400;
	n->mtuprobes = -1;
	answer_to(n, true, old);
	answer_to(n, false, unasked);
	assert_true(answer_tells_mtu(n, unasked, 1400));
	assert_true(answer_tells_mtu(n, unasked, 1450));
	assert_false(node_mtu_just_forgotten(n));

	/* Our line has changed: the size stays for a moment, answers to old questions do not count */
	forget_node_mtu_soon(n);
	assert_int_equal(1400, n->minmtu);
	assert_true(n->mtu_forget_due);
	assert_false(answer_is_of_this_line(n, old, sizeof(old)));
	assert_false(answer_is_of_this_line(n, unasked, sizeof(unasked)));
	assert_false(answer_tells_mtu(n, unasked, 1450));       /* and nothing unasked raises it */

	uint8_t mark[sizeof(n->line_mark)];
	memcpy(mark, n->line_mark, sizeof(mark));
	forget_node_mtu(n);
	assert_false(n->mtu_forget_due);
	assert_memory_equal(mark, n->line_mark, sizeof(mark));
	assert_int_equal(0, n->mtuprobes);
	assert_int_equal(MINMTU, n->minmtu);
	assert_int_equal(MTU, n->maxmtu);
	assert_true(n->status.udp_confirmed);                   /* small packets stay with UDP */
	assert_false(answer_is_of_this_line(n, old, sizeof(old)));

	assert_true(node_mtu_just_forgotten(n));
	now.tv_usec = 999999;
	assert_true(node_mtu_just_forgotten(n));
	now.tv_sec++;
	now.tv_usec = 0;
	assert_false(node_mtu_just_forgotten(n));
	now.tv_sec += 25 * 86400;                               /* more milliseconds than 31 bits hold */
	assert_false(node_mtu_just_forgotten(n));

	/* The search is on: only what we asked for */
	answer_to(n, true, asked);
	assert_true(answer_tells_mtu(n, asked, 1400));
	assert_false(answer_tells_mtu(n, unasked, 1400));
	assert_false(answer_tells_mtu(n, unasked, MINMTU));

	/* A size is found: what they tell by themselves may confirm it, not raise it, however late it comes */
	n->minmtu = n->maxmtu = 1200;
	n->mtuprobes = -1;
	assert_true(answer_tells_mtu(n, unasked, 1200));
	assert_false(answer_tells_mtu(n, unasked, 1400));
	assert_true(answer_tells_mtu(n, asked, 1201));

	/* A size that was never found does not grow by forgetting it */
	n->minmtu = 0;
	forget_node_mtu(n);
	assert_int_equal(0, n->minmtu);
}

/* The question of the size we had is answered on the new line: it stays, or comes back */
static void test_size_proven_on_the_new_line(void **state) {
	(void)state;
	uint8_t asked[MIN_PROBE_SIZE], unasked[MIN_PROBE_SIZE];
	node_t *n = make_node("mac", "192.0.2.1", "655", true);
	now.tv_sec = 1000000;
	n->minmtu = n->maxmtu = 1400;
	n->mtuprobes = -1;

	/* No change, no question, and nothing to keep */
	answer_to(n, true, asked);
	assert_int_equal(0, node_mtu_to_ask(n));
	assert_false(keep_node_mtu(n, asked, 1400));

	/* Not more than a few questions for one change */
	forget_node_mtu_soon(n);

	for(int i = 0; i < 10; i++) {
		assert_int_equal(i < MTU_QUESTIONS ? 1400 : 0, node_mtu_to_ask(n));
	}

	answer_to(n, true, asked);
	answer_to(n, false, unasked);
	assert_false(keep_node_mtu(n, unasked, 1400));
	assert_false(keep_node_mtu(n, asked, MIN_PROBE_SIZE));
	assert_false(keep_node_mtu(n, asked, 1399));
	assert_true(n->mtu_forget_due);
	assert_true(keep_node_mtu(n, asked, 1400));
	assert_false(n->mtu_forget_due);
	assert_int_equal(1400, n->minmtu);

	/* The next change asks again; no question once it is answered */
	forget_node_mtu_soon(n);
	assert_int_equal(1400, node_mtu_to_ask(n));
	answer_to(n, true, asked);
	assert_true(keep_node_mtu(n, asked, 1400));
	assert_int_equal(0, node_mtu_to_ask(n));

	/* Forgotten at once, and changed once more: the size to ask for is still the one we had */
	forget_node_mtu_soon(n);
	forget_node_mtu(n);
	forget_node_mtu_soon(n);
	assert_int_equal(MINMTU, n->minmtu);
	assert_int_equal(1400, node_mtu_to_ask(n));

	/* Without UDP, or at another address, there is nothing to ask */
	udp_unconfirm(n);
	assert_int_equal(0, node_mtu_to_ask(n));
}

/* A node whose own packet has moved it from one address to another. Enough came for a question. */
#define ENOUGH (MIN_PROBE_SIZE + SPTPS_DATAGRAM_OVERHEAD)

static int move_to(node_t *n, const char *address, size_t came) {
	const sockaddr_t before = n->address;
	const sockaddr_t sa = str2sockaddr(address, "655");
	const length_t mtu = n->udp_moved ? n->udp_moved_mtu : n->minmtu;
	update_node_udp(n, &sa);
	return node_moved_itself(n, &before, mtu, came);
}

static void test_moved_node_is_asked_once(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	n->minmtu = 1439;
	now.tv_sec = 1000;
	now.tv_usec = 500000;

	assert_int_equal(0, move_to(n, "203.0.113.1", ENOUGH));
	n->udp_moved_asked = now;       /* as the caller does when it asks */
	assert_true(n->udp_moved);
	assert_false(n->status.udp_confirmed);
	assert_int_equal(0, n->minmtu);
	assert_int_equal(1439, n->udp_moved_mtu);

	/* Two addresses in turn: one question a second and no more, and the size is not forgotten over it */
	int asked = 0;

	for(int i = 0; i < 40; i++) {
		now.tv_usec += 100000;

		if(now.tv_usec >= 1000000) {
			now.tv_usec -= 1000000;
			now.tv_sec++;
		}

		const int wait = move_to(n, i % 2 ? "203.0.113.1" : "192.0.2.1", ENOUGH);
		assert_true(n->udp_moved);

		/* Held back it is not lost: the rest of the second is the time to wait */
		struct timeval passed;
		timersub(&now, &n->udp_moved_asked, &passed);
		assert_int_equal(passed.tv_sec ? 0 : 1000 - passed.tv_usec / 1000, wait);

		if(!wait) {
			n->udp_moved_asked = now;
			asked++;
		}
	}

	assert_int_equal(4, asked);
	assert_int_equal(1439, n->udp_moved_mtu);
}

static void test_moved_node_gets_no_more_than_it_sent(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	now.tv_sec = 1000;
	assert_int_equal(-1, move_to(n, "203.0.113.1", ENOUGH - 1));
	assert_true(n->udp_moved);

	/* It has not cost the question of this second */
	assert_int_equal(0, move_to(n, "203.0.113.2", ENOUGH));
}

static void test_moved_node_pinned_or_no_discovery(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	const sockaddr_t before = n->address;
	now.tv_sec = 1000;

	n->status.udp_pinned = true;
	assert_int_equal(-1, node_moved_itself(n, &before, 1439, ENOUGH));
	assert_false(n->udp_moved);
	n->status.udp_pinned = false;

	udp_discovery = false;
	assert_int_equal(-1, node_moved_itself(n, &before, 1439, ENOUGH));
	assert_false(n->udp_moved);
	udp_discovery = true;
}

static void test_moved_node_only_its_own_answer_proves(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	const sockaddr_t old = str2sockaddr("192.0.2.1", "655");
	uint8_t answer[MIN_PROBE_SIZE] = {2};
	now.tv_sec = 1000;
	move_to(n, "203.0.113.1", ENOUGH);

	/* n's answer to a question that went elsewhere, sent on from there */
	memset(answer + LINE_MARK, n->udp_moved_mark[0] ^ 1, 4);
	assert_false(answer_is_from_where_it_moved(n, &n->address, answer, sizeof(answer)));

	memcpy(answer + LINE_MARK, n->udp_moved_mark, 4);
	assert_true(answer_is_from_where_it_moved(n, &n->address, answer, sizeof(answer)));
	assert_false(answer_is_from_where_it_moved(n, &old, answer, sizeof(answer)));
	assert_false(answer_is_from_where_it_moved(n, NULL, answer, sizeof(answer)));
	assert_false(answer_is_from_where_it_moved(n, &n->address, answer, sizeof(answer) - 1));

	/* Another move, another mark */
	move_to(n, "203.0.113.2", ENOUGH);
	assert_false(answer_is_from_where_it_moved(n, &n->address, answer, sizeof(answer)));

	/* Whoever asks there: one a second */
	assert_true(may_ask_where_it_moved(n));
	assert_false(may_ask_where_it_moved(n));
	now.tv_sec++;
	assert_true(may_ask_where_it_moved(n));
}

static void test_moved_node_late_answer(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	const sockaddr_t old = str2sockaddr("192.0.2.1", "655");
	const sockaddr_t other = str2sockaddr("198.51.100.1", "655");
	now.tv_sec = 1000;
	assert_false(node_was_there_before(n, &old));
	move_to(n, "203.0.113.1", ENOUGH);

	assert_true(node_was_there_before(n, &old));
	assert_false(node_was_there_before(n, &other));
	assert_false(node_was_there_before(n, &n->address));

	/* Later it is news: it is there again */
	now.tv_sec += UDP_MOVED_TIME;
	assert_false(node_was_there_before(n, &old));
}

static void test_moved_node_any_other_update_ends_it(void **state) {
	(void)state;
	node_t *n = make_node("a", "192.0.2.1", "655", true);
	const sockaddr_t told = str2sockaddr("198.51.100.1", "655");
	now.tv_sec = 1000;
	move_to(n, "203.0.113.1", ENOUGH);
	update_node_udp(n, &told);
	assert_false(n->udp_moved);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_shared_address_confirmed_first, setup, teardown),
		cmocka_unit_test_setup_teardown(test_shared_address_confirmed_last, setup, teardown),
		cmocka_unit_test_setup_teardown(test_lookup_by_id_needs_the_exact_address, setup, teardown),
		cmocka_unit_test_setup_teardown(test_only_answers_of_this_line_count, setup, teardown),
		cmocka_unit_test_setup_teardown(test_forgotten_size, setup, teardown),
		cmocka_unit_test_setup_teardown(test_size_proven_on_the_new_line, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_is_asked_once, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_gets_no_more_than_it_sent, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_pinned_or_no_discovery, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_only_its_own_answer_proves, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_late_answer, setup, teardown),
		cmocka_unit_test_setup_teardown(test_moved_node_any_other_update_ends_it, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
