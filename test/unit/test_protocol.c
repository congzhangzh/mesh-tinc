#include "unittest.h"
#include "../../src/conf.h"
#include "../../src/event.h"
#include "../../src/protocol.h"

static void test_get_invalid_request(void **state) {
	(void)state;

	assert_null(get_request_entry(ALL));
	assert_null(get_request_entry(LAST));
}

static void test_get_valid_request_returns_nonnull(void **state) {
	(void)state;

	for(request_t req = ID; req < LAST; ++req) {
		const request_entry_t *ent = get_request_entry(req);
		assert_non_null(ent);
		assert_non_null(ent->name);
	}
}

// Requests are kept for a PingInterval, so that one that comes round again is known. After that they are to be forgotten,
// also when new ones come all the time: each new one must not put off the next look at the old ones.
static void test_old_requests_are_forgotten_while_new_ones_come(void **state) {
	(void)state;
	struct timeval diff;
	pinginterval = 60;
	gettimeofday(&now, NULL);
	const time_t start = now.tv_sec;

	now.tv_sec = start - 100;
	assert_false(seen_request("old"));
	assert_true(seen_request("old"));

	for(int age = 95; age >= 0; age -= 5) {
		char request[32];
		snprintf(request, sizeof(request), "new %d", age);
		now.tv_sec = start - age;
		assert_false(seen_request(request));
	}

	timeout_execute(&diff);
	assert_true(seen_request("new 0"));
	assert_true(seen_request("new 30"));
	assert_false(seen_request("new 95"));
	assert_false(seen_request("old"));
	exit_requests();
}

static void test_requests_are_aged_again_after_a_quiet_time(void **state) {
	(void)state;
	struct timeval diff;
	pinginterval = 60;
	gettimeofday(&now, NULL);
	const time_t start = now.tv_sec;

	// Nothing is left after the first look, so the timer rests; the next request must start it again
	now.tv_sec = start - 300;
	assert_false(seen_request("first"));
	timeout_execute(&diff);
	assert_null(timeout_execute(&diff));

	now.tv_sec = start - 100;
	assert_false(seen_request("second"));
	timeout_execute(&diff);
	assert_false(seen_request("second"));
	exit_requests();
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_get_invalid_request),
		cmocka_unit_test(test_get_valid_request_returns_nonnull),
		cmocka_unit_test(test_old_requests_are_forgotten_while_new_ones_come),
		cmocka_unit_test(test_requests_are_aged_again_after_a_quiet_time),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
