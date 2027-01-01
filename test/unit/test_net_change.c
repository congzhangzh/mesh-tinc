#include "unittest.h"
#include "../../src/connection.h"
#include "../../src/event.h"
#include "../../src/net.h"
#include "../../src/net_change.h"
#include "../../src/protocol.h"
#include "../../src/xalloc.h"

static way_t way(unsigned int index, uint8_t from) {
	return (way_t) {
		.known = true, .index = index, .from = {from}
	};
}

static void test_way(void **state) {
	(void)state;
	way_t known = {0};
	const way_t none = {0};
	const way_t a = way(2, 10), b = way(3, 10), c = way(2, 11);

	assert_false(way_changed(&known, &a));          // the first look
	assert_false(way_changed(&known, &a));
	assert_true(way_changed(&known, &b));           // another interface
	assert_false(way_changed(&known, &b));
	assert_true(way_changed(&known, &a));
	assert_true(way_changed(&known, &c));           // another address
	assert_false(way_changed(&known, &none));       // no way: nothing to ask or dial
	assert_false(way_changed(&known, &none));
	assert_true(way_changed(&known, &c));           // back, though it is the same one
	assert_false(way_changed(&known, &c));

	way_t dial = {0};
	assert_false(way_changed(&dial, &none));        // there was none when we dialled
	assert_true(way_changed(&dial, &a));
}

static void test_carrier(void **state) {
	(void)state;
	assert_false(carrier_back(2, true));            // not known before
	assert_false(carrier_back(2, true));
	assert_false(carrier_back(2, false));
	assert_false(carrier_back(3, false));
	assert_true(carrier_back(2, true));
	assert_false(carrier_back(2, true));
	assert_true(carrier_back(3, true));
	net_change_stop();
}

// PONGs come in the order of the PINGs
static void test_only_the_answer_to_our_ping_counts(void **state) {
	(void)state;
	connection_t *c = new_connection();
	c->name = xstrdup("peer");
	c->hostname = xstrdup("test");
	now.tv_sec = 1000;

	assert_true(net_change_pong(c));                // nothing asked

	// PINGs 2 and 3 are out, the third one is ours
	c->pings_sent = c->check_ping = 3;
	c->check_sent = now.tv_sec;
	c->last_ping_time = now.tv_sec - 4;
	assert_false(net_change_pong(c));
	assert_int_equal(now.tv_sec, c->last_ping_time);
	assert_int_equal(3, c->check_ping);
	assert_true(net_change_pong(c));
	assert_int_equal(0, c->check_ping);
	free_connection(c);
}

// The PONG drops a dial beside the connection, but not once our ACK is out: the peer may have moved to it
static void check_dial(bool ack_sent, bool beside, bool stays) {
	outgoing_t outgoing = {0};
	node_t *n = new_node("peer");
	outgoing.node = n;
	connection_t *old = new_connection();
	connection_t *dial = new_connection();
	old->name = xstrdup("peer");
	old->hostname = xstrdup("old");
	dial->name = xstrdup("peer");
	dial->hostname = xstrdup("dial");
	old->node = n;
	n->connection = old;
	old->outgoing = dial->outgoing = &outgoing;
	old->pings_sent = old->check_ping = 1;
	dial->status.path_dial = true;
	dial->beside = beside;
	dial->ack_sent = ack_sent;
	dial->socket = old->socket = -1;
	connection_add(old);
	connection_add(dial);

	assert_true(net_change_pong(old));
	assert_int_equal(stays ? 2 : 1, connection_list.count);
	assert_ptr_equal(old, connection_list.head->data);

	n->connection = NULL;
	list_empty_list(&connection_list);
	free_node(n);
}

static void test_pong_drops_the_dial(void **state) {
	(void)state;
	check_dial(false, true, false);
	check_dial(true, true, true);
	check_dial(false, false, true);                 // a dial of PathOrder has its own reason
}

static int setup_myself(void **state) {
	(void)state;
	myself = new_node("myself");
	node_add(myself);
	return 0;
}

static int teardown_myself(void **state) {
	(void)state;
	exit_nodes();
	myself = NULL;
	return 0;
}

// Big packets go by TCP once their size is forgotten: not before TCP can take them
static void check_forget(bool pong, bool another, int seconds, bool waits) {
	node_t *n = new_node("peer");
	connection_t *old = new_connection();
	connection_t *next = new_connection();
	old->name = xstrdup("peer");
	old->hostname = xstrdup("old");
	next->name = xstrdup("peer");
	next->hostname = xstrdup("next");
	old->socket = next->socket = -1;
	old->node = next->node = n;
	n->connection = old;
	n->nexthop = n;
	n->status.reachable = true;
	n->minmtu = n->maxmtu = 1439;
	n->mtuprobes = -1;
	node_add(n);
	now.tv_sec += 100;

	// Is it still there? Nothing but a PONG tells
	old->pings_sent = old->check_ping = 1;
	network_changed();
	assert_int_equal(1439, n->minmtu);
	assert_int_equal(1439, n->maxmtu);
	assert_true(n->line_marked);                    // answers to questions of before do not count from now on

	uint8_t mark[sizeof(n->line_mark)];
	memcpy(mark, n->line_mark, sizeof(mark));

	if(pong) {
		assert_true(net_change_pong(old));
	}

	if(another) {
		n->connection = next;
		net_change_activated(next);
	}

	now.tv_sec += seconds;
	net_change_tick();
	assert_int_equal(waits ? 1439 : MINMTU, n->minmtu);
	assert_int_equal(waits ? 1439 : MTU, n->maxmtu);
	assert_memory_equal(mark, n->line_mark, sizeof(mark));

	n->connection = NULL;
	free_connection(old);
	free_connection(next);
	node_del(n);
	net_change_stop();
}

static void test_the_size_stays_until_tcp_can_take_the_packets(void **state) {
	(void)state;
	check_forget(false, false, 0, true);
	check_forget(false, false, 3, true);
	check_forget(false, false, 4, false);           // a line that swallows them needs the search
	check_forget(true, false, 0, false);
	check_forget(false, true, 0, false);
}

// The wait of a second before we ask for the size counts from the change, and a second change starts all of it again.
// A size that was reset meanwhile is not forgotten once more: the search for it is under way.
static void test_forgetting_late_does_not_wait_again(void **state) {
	(void)state;
	node_t *n = new_node("peer");
	connection_t *c = new_connection();
	c->name = xstrdup("peer");
	c->hostname = xstrdup("test");
	c->socket = -1;
	c->node = n;
	n->connection = c;
	n->nexthop = n;
	n->status.reachable = true;
	n->minmtu = n->maxmtu = 1439;
	n->mtuprobes = -1;
	node_add(n);
	now.tv_sec += 100;
	c->pings_sent = c->check_ping = 1;

	network_changed();
	assert_true(node_mtu_just_forgotten(n));
	now.tv_sec += 3;
	network_changed();                              // another one
	now.tv_sec += 3;
	net_change_tick();
	assert_int_equal(1439, n->minmtu);
	now.tv_sec += 1;
	net_change_tick();
	assert_int_equal(MINMTU, n->minmtu);
	assert_false(node_mtu_just_forgotten(n));

	// Found again: nothing is left to do of the change before
	n->minmtu = n->maxmtu = 1300;
	n->mtuprobes = -1;
	now.tv_sec += 1;
	net_change_tick();
	assert_int_equal(1300, n->minmtu);

	// UDP is given up, comes back and finds a size, all before the wait is over
	now.tv_sec += 100;
	network_changed();
	assert_true(n->mtu_forget_due);
	udp_unconfirm(n);
	assert_false(n->mtu_forget_due);
	n->minmtu = 1200;
	n->mtuprobes = 3;
	now.tv_sec += 10;
	net_change_tick();
	assert_int_equal(1200, n->minmtu);
	assert_int_equal(3, n->mtuprobes);

	// Without a connection of its own the one of its next hop counts, for big packets go there
	node_t *far = new_node("far");
	far->nexthop = n;
	far->status.reachable = true;
	far->minmtu = far->maxmtu = 1439;
	node_add(far);
	now.tv_sec += 100;
	network_changed();
	assert_int_equal(1439, far->minmtu);
	assert_true(net_change_pong(c));
	assert_int_equal(MINMTU, far->minmtu);

	n->connection = NULL;
	free_connection(c);
	node_del(far);
	node_del(n);
	net_change_stop();
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_way),
		cmocka_unit_test(test_carrier),
		cmocka_unit_test(test_only_the_answer_to_our_ping_counts),
		cmocka_unit_test(test_pong_drops_the_dial),
		cmocka_unit_test_setup_teardown(test_the_size_stays_until_tcp_can_take_the_packets, setup_myself, teardown_myself),
		cmocka_unit_test_setup_teardown(test_forgetting_late_does_not_wait_again, setup_myself, teardown_myself),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
