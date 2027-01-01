#include "unittest.h"
#include "../../src/netutl.h"

static void test_service_to_port_invalid(void **state) {
	(void)state;

	assert_int_equal(0, service_to_port(NULL));
	assert_int_equal(0, service_to_port(""));
	assert_int_equal(0, service_to_port("-1"));
	assert_int_equal(0, service_to_port("foobar"));
}

static void test_service_to_port_valid(void **state) {
	(void)state;

	assert_int_equal(22, service_to_port("ssh"));
	assert_int_equal(80, service_to_port("http"));
	assert_int_equal(443, service_to_port("https"));
	assert_int_equal(1234, service_to_port("1234"));
}

static void test_is_local_connection_ipv4(void **state) {
	(void)state;

	sockaddr_t sa;

	assert_true(inet_pton(AF_INET, "127.0.0.0", &sa.in.sin_addr));
	sa.sa.sa_family = AF_INET;
	assert_true(is_local_connection(&sa));

	assert_true(inet_pton(AF_INET, "127.42.13.5", &sa.in.sin_addr));
	sa.sa.sa_family = AF_INET;
	assert_true(is_local_connection(&sa));

	assert_true(inet_pton(AF_INET, "127.255.255.255", &sa.in.sin_addr));
	sa.sa.sa_family = AF_INET;
	assert_true(is_local_connection(&sa));

	assert_true(inet_pton(AF_INET, "128.0.0.1", &sa.in.sin_addr));
	sa.sa.sa_family = AF_INET;
	assert_false(is_local_connection(&sa));
}

static void test_is_local_connection_ipv6(void **state) {
	(void)state;

	sockaddr_t sa;

	assert_true(inet_pton(AF_INET6, "::1", &sa.in6.sin6_addr));
	sa.sa.sa_family = AF_INET6;
	assert_true(is_local_connection(&sa));

	assert_true(inet_pton(AF_INET6, "::1:1", &sa.in6.sin6_addr));
	sa.sa.sa_family = AF_INET6;
	assert_false(is_local_connection(&sa));

	assert_true(inet_pton(AF_INET6, "fe80::", &sa.in6.sin6_addr));
	sa.sa.sa_family = AF_INET6;
	assert_false(is_local_connection(&sa));
}

static void test_is_local_connection_unix(void **state) {
	(void)state;

	sockaddr_t sa = {.sa.sa_family = AF_UNIX};
	assert_true(is_local_connection(&sa));
}

static bool home(const char *address) {
	sockaddr_t sa = str2sockaddr(address, "655");
	const bool result = is_home_address(&sa);
	sockaddrfree(&sa);
	return result;
}

static void test_is_home_address(void **state) {
	(void)state;

	static const char *const yes[] = {
		"10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255",
		"169.254.0.0", "169.254.255.255", "fe80::1", "febf::1", "fc00::1", "fdff::1",
	};
	static const char *const no[] = {
		"9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0",
		"169.253.255.255", "169.255.0.0", "203.0.113.1", "fec0::1", "fbff::1", "fe00::1", "2001:db8::1", "::1",
	};

	for(size_t i = 0; i < sizeof(yes) / sizeof(*yes); i++) {
		assert_true(home(yes[i]));
	}

	for(size_t i = 0; i < sizeof(no) / sizeof(*no); i++) {
		assert_false(home(no[i]));
	}

	const sockaddr_t local = {.sa.sa_family = AF_UNIX};
	assert_false(is_home_address(&local));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_service_to_port_invalid),
		cmocka_unit_test(test_service_to_port_valid),
		cmocka_unit_test(test_is_local_connection_ipv4),
		cmocka_unit_test(test_is_local_connection_ipv6),
		cmocka_unit_test(test_is_local_connection_unix),
		cmocka_unit_test(test_is_home_address),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
