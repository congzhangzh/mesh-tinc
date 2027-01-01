#include "unittest.h"
#include "../../src/net.h"
#include "../../src/node.h"
#include "../../src/protocol.h"
#include "../../src/xalloc.h"

// We are "me", a relay between "a" and "b", both neighbours. We know a third node, "new", by name only: news of its
// links has not come yet, as after a restart.

static size_t nsent;
static char sent[MAX_STRING_SIZE];
static connection_t *conn_a;
static connection_t *conn_b;

// NOLINTBEGIN(misc-use-internal-linkage)
bool __wrap_send_request(connection_t *c, const char *format, ...);

bool __wrap_send_request(connection_t *c, const char *format, ...) {
	assert_non_null(c);
	va_list ap;
	va_start(ap, format);
	vsnprintf(sent, sizeof(sent), format, ap);
	va_end(ap);
	nsent++;
	return true;
}
// NOLINTEND(misc-use-internal-linkage)

static connection_t *add_neighbour(const char *name) {
	connection_t *c = new_connection();
	c->name = xstrdup(name);
	c->hostname = xstrdup("test");
	node_t *n = new_node(name);
	n->hostname = xstrdup("test");
	n->connection = c;
	n->nexthop = n->via = n;
	n->status.reachable = true;
	n->options = 7 << 24;
	node_add(n);
	return c;
}

static int setup(void **state) {
	(void)state;
	nsent = 0;
	myself = new_node("me");
	myself->nexthop = myself->via = myself;
	myself->status.reachable = true;
	node_add(myself);
	conn_a = add_neighbour("a");
	conn_b = add_neighbour("b");
	node_add(new_node("new"));
	return 0;
}

static int teardown(void **state) {
	(void)state;
	free_connection(conn_a);
	free_connection(conn_b);
	exit_nodes();
	myself = NULL;
	return 0;
}

static bool udp_info(const char *from, const char *to) {
	char request[MAX_STRING_SIZE];
	snprintf(request, sizeof(request), "%d %s %s 192.0.2.1 655", UDP_INFO, from, to);
	return udp_info_h(conn_a, request);
}

static bool mtu_info(const char *from, const char *to) {
	char request[MAX_STRING_SIZE];
	snprintf(request, sizeof(request), "%d %s %s 1400", MTU_INFO, from, to);
	return mtu_info_h(conn_a, request);
}

static void test_info_is_passed_on(void **state) {
	(void)state;
	assert_true(udp_info("a", "b"));
	assert_int_equal(1, nsent);
	assert_true(mtu_info("a", "b"));
	assert_int_equal(2, nsent);
	assert_string_equal("23 a b 1400", sent);
}

// Not passed on, and no reason to close the connection
static void test_udp_info_with_unreachable_node(void **state) {
	(void)state;
	assert_true(udp_info("a", "new"));
	assert_true(udp_info("new", "b"));
	assert_int_equal(0, nsent);
}

static void test_mtu_info_with_unreachable_node(void **state) {
	(void)state;
	assert_true(mtu_info("a", "new"));
	assert_true(mtu_info("new", "b"));
	assert_int_equal(0, nsent);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_info_is_passed_on, setup, teardown),
		cmocka_unit_test_setup_teardown(test_udp_info_with_unreachable_node, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mtu_info_with_unreachable_node, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
