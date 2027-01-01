#include "unittest.h"
#include "../../src/connection.h"
#include "../../src/moved_peer.h"
#include "../../src/net.h"
#include "../../src/netutl.h"
#include "../../src/node.h"
#include "../../src/xalloc.h"

static int questions, first_ms, last_ms;
static size_t asked_size;
static struct timeval start;
static node_t *phone, *hub;
static connection_t *c;

static int ms_passed(void) {
	struct timeval passed;
	timersub(&now, &start, &passed);
	return (int)(passed.tv_sec * 1000 + passed.tv_usec / 1000);
}

extern void __wrap_ask_moved_peer(node_t *n, const sockaddr_t *told, size_t len);
void __wrap_ask_moved_peer(node_t *n, const sockaddr_t *told, size_t len) {
	(void)told;
	assert_ptr_equal(phone, n);
	asked_size = len;
	last_ms = ms_passed();

	if(!questions++) {
		first_ms = last_ms;
	}
}

/* So many milliseconds pass */
static void pass(int ms) {
	while(ms--) {
		now.tv_usec += 1000;

		if(now.tv_usec >= 1000000) {
			now.tv_sec++;
			now.tv_usec -= 1000000;
		}

		timeout_t *timer = &phone->moved.timer;

		if(timer->cb && timercmp(&timer->tv, &now, <)) {
			timer->cb(timer->data);

			if(timercmp(&timer->tv, &now, <)) {
				timeout_del(timer);
			}
		}
	}
}

static node_t *make_node(const char *name, const char *address) {
	node_t *n = new_node(name);
	n->status.reachable = n->status.sptps = n->status.validkey = true;
	n->via = n;
	n->udp_keepalive = 20;                          // the default PathOrder is not in charge then
	node_add(n);
	sockaddr_t sa = str2sockaddr(address, "655");
	update_node_udp(n, &sa);
	n->status.udp_confirmed = true;
	n->minmtu = 1400;
	return n;
}

static int setup(void **state) {
	(void)state;
	now.tv_sec = 1000;
	now.tv_usec = 0;
	start = now;
	questions = first_ms = last_ms = 0;
	myself = new_node("myself");
	node_add(myself);
	hub = make_node("hub", "192.0.2.1");
	phone = make_node("phone", "192.0.2.3");
	c = new_connection();
	c->node = hub;
	return 0;
}

static int teardown(void **state) {
	(void)state;
	free_connection(c);
	exit_nodes();
	myself = NULL;
	return 0;
}

static void phone_moved_at_hub(void) {
	moved_peer_edge(c, hub, phone, &phone->address);
}

static void told_all(void) {
	moved_peer_edge(c, hub, myself, &hub->address);
}

/* What the phone sends back to a question of ours that it got */
static void answer(bool of_this_line) {
	uint8_t probe[MIN_PROBE_SIZE] = {2};
	mark_question(phone, probe);
	probe[LINE_MARK] ^= !of_this_line;

	if(answer_is_of_this_line(phone, probe, sizeof(probe))) {
		phone->status.udp_confirmed = true;
		moved_peer_answered(phone, &phone->address, sizeof(probe));
		phone->minmtu = MAX(phone->minmtu, asked_size);         // that gets there, too
	}
}

// Only what the hub itself says after it has told all that it knew
static void test_who_has_moved(void **state) {
	(void)state;
	phone_moved_at_hub();
	pass(5000);
	assert_int_equal(0, questions);

	told_all();
	moved_peer_edge(c, phone, hub, &hub->address);  // passed on by the hub
	pass(5000);
	assert_int_equal(0, questions);

	connection_t ours = {0};
	phone->connection = &ours;                      // we would see it ourselves
	phone_moved_at_hub();
	phone->connection = NULL;
	pass(5000);
	assert_int_equal(0, questions);

	phone_moved_at_hub();
	pass(5000);
	assert_int_equal(8, questions);
}

static void test_not_ours(void **state) {
	(void)state;
	told_all();
	phone->status.udp_pinned = true;
	phone_moved_at_hub();
	moved_peer_here(phone, &phone->address);
	phone->status.udp_pinned = false;

	phone->udp_keepalive = 0;                       // PathOrder has its own rule
	phone_moved_at_hub();
	moved_peer_here(phone, &phone->address);
	phone->udp_keepalive = 20;

	phone->via = hub;                               // a relay: no questions go to it
	phone_moved_at_hub();
	phone->via = phone;

	phone->status.reachable = false;
	phone_moved_at_hub();
	phone->status.reachable = true;

	pass(5000);
	assert_int_equal(0, questions);
	assert_true(phone->status.udp_confirmed);
}

// One that is told asks first, and longer if the way is a long one
static void check_wait(int rtt, int wait) {
	phone->udp_ping_rtt = rtt;
	told_all();
	phone_moved_at_hub();
	pass(wait - 10);
	assert_true(phone->status.udp_confirmed);
	pass(20);
	assert_false(phone->status.udp_confirmed);
	assert_true(questions >= 3 && first_ms <= 2);
	answer(true);
	assert_true(phone->status.udp_confirmed);
	assert_int_equal(1400, asked_size);             // the size it had is the first to be tried
}

static void test_wait(void **state) {
	(void)state;
	check_wait(-1, 1200);
}

static void test_wait_on_a_fast_line(void **state) {
	(void)state;
	check_wait(200000, 1200);
}

static void test_wait_on_a_slow_line(void **state) {
	(void)state;
	check_wait(800000, 1600);
}

static void test_wait_on_a_very_slow_line(void **state) {
	(void)state;
	check_wait(3000000, 3800);
}

static void test_answer_in_time(void **state) {
	(void)state;
	told_all();
	phone_moved_at_hub();
	pass(200);
	answer(true);
	pass(10000);
	assert_int_equal(1, questions);
	assert_true(phone->status.udp_confirmed);
	assert_int_equal(1400, phone->minmtu);
}

// At the node it is connected to, TCP has just shown that it works
static void test_leaves_at_once(void **state) {
	(void)state;
	moved_peer_here(phone, &phone->address);
	assert_false(phone->status.udp_confirmed);
	pass(200);
	answer(false);                                  // to a question from before: that way may be dead
	assert_false(phone->status.udp_confirmed);
	answer(true);
	assert_true(phone->status.udp_confirmed);

	pass(4800);                                     // again after 5 s: ask first
	moved_peer_here(phone, &phone->address);
	assert_true(phone->status.udp_confirmed);
	pass(1300);
	assert_false(phone->status.udp_confirmed);
}

// 100 messages a second for a minute, all answered or none
static void check_flood(bool here, bool answers, int max_left) {
	int rounds = 0, left = 0;
	uint8_t mark[sizeof(phone->line_mark)] = {0};
	told_all();

	for(int i = 0; i < 6000; i++) {
		const bool before = phone->status.udp_confirmed;

		if(here) {
			moved_peer_here(phone, &phone->address);
		} else {
			phone_moved_at_hub();
		}

		pass(10);
		left += before && !phone->status.udp_confirmed;

		if(memcmp(mark, phone->line_mark, sizeof(mark))) {
			memcpy(mark, phone->line_mark, sizeof(mark));
			rounds++;
		}

		if(answers) {
			answer(true);
		}
	}

	print_message("%s, %s: %d rounds, left UDP %d times, %d questions\n", here ? "here" : "told", answers ? "answered" : "not answered", rounds, left, questions);
	assert_true(rounds >= 25 && rounds <= 30);
	assert_true(left <= max_left);
	assert_true(questions <= 30 * 6);
}

static void test_flood_here(void **state) {
	(void)state;
	check_flood(true, true, 6);
}

static void test_flood_told(void **state) {
	(void)state;
	check_flood(false, true, 0);
}

static void test_flood_told_no_answer(void **state) {
	(void)state;
	check_flood(false, false, 1);
}

// The mark must not stay for ever: other nodes also tell us sizes without being asked
static void test_the_mark_ends(void **state) {
	(void)state;
	uint8_t unasked[MIN_PROBE_SIZE] = {2};
	assert_true(answer_is_of_this_line(phone, unasked, sizeof(unasked)));

	moved_peer_here(phone, &phone->address);
	pass(60000);
	assert_false(answer_is_of_this_line(phone, unasked, sizeof(unasked)));  // it has not answered yet
	answer(true);
	pass(29000);
	assert_false(answer_is_of_this_line(phone, unasked, sizeof(unasked)));
	pass(31000);
	assert_true(answer_is_of_this_line(phone, unasked, sizeof(unasked)));
	assert_false(phone->line_marked);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_who_has_moved, setup, teardown),
		cmocka_unit_test_setup_teardown(test_not_ours, setup, teardown),
		cmocka_unit_test_setup_teardown(test_wait, setup, teardown),
		cmocka_unit_test_setup_teardown(test_wait_on_a_fast_line, setup, teardown),
		cmocka_unit_test_setup_teardown(test_wait_on_a_slow_line, setup, teardown),
		cmocka_unit_test_setup_teardown(test_wait_on_a_very_slow_line, setup, teardown),
		cmocka_unit_test_setup_teardown(test_answer_in_time, setup, teardown),
		cmocka_unit_test_setup_teardown(test_leaves_at_once, setup, teardown),
		cmocka_unit_test_setup_teardown(test_flood_here, setup, teardown),
		cmocka_unit_test_setup_teardown(test_flood_told, setup, teardown),
		cmocka_unit_test_setup_teardown(test_flood_told_no_answer, setup, teardown),
		cmocka_unit_test_setup_teardown(test_the_mark_ends, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
