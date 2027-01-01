#include "unittest.h"
#include "../../src/node.h"
#include "../../src/event.h"
#include "../../src/relay_choice.h"

// A made-up world: one node that our data is for, the way the map says, and nodes in between. Every second relay_choose()
// is asked, as tinc does, and a way has a result LOSS_TIME seconds after our data began to take it.
enum { MAP, NEAR, OTHER, HUB, WAYS };

typedef struct made_up_t {
	int loses;                      // permille, 1000: nothing arrives
	int rtt;
	bool answers;                   // to our probes
	bool allowed;                   // UDPRelay = yes
	int takes_time;                 // seconds until it answers, 0: that is said above
} made_up_t;

typedef struct world_t {
	made_up_t way[WAYS];
	node_t node[WAYS];
	relay_choice_t c;
	loss_meter_t result;
	int lost;                       // the sum of a second's permilles, since the last result
	time_t since;                   // our data takes this way since then
	int rate;                       // packets per second
	bool direct, family_busy;
	bool unanswered;                // our first data had no answer, and has none as long as nobody is there
	bool nobody;
	int steps[RELAY_LEAVE + 1];
	int seconds[WAYS];
} world_t;

static void assert_within(int value, int least, int most) {
	if(value < least || value > most) {
		fail_msg("%d is not within %d and %d", value, least, most);
	}
}

static world_t new_world(void) {
	now.tv_sec = 100000;
	loss_limit = LOSS_LIMIT;
	world_t w = {
		.way = {{0, 100, true, true, 0}, {0, 100, true, true, 0}, {0, 100, true, false, 0}, {0, 300, true, false, 0}},
		.since = now.tv_sec, .rate = 50, .direct = true,
	};
	return w;
}

static int in_use(world_t *w) {
	for(int i = NEAR; i < WAYS; i++) {
		if(w->c.over == &w->node[i]) {
			return i;
		}
	}

	return MAP;
}

static bool tried(const world_t *w, int i) {
	for(int t = 0; t < w->c.tries; t++) {
		if(w->c.tried[t] == &w->node[i]) {
			return true;
		}
	}

	return false;
}

static relay_step_t second(world_t *w) {
	now.tv_sec++;
	const int use = in_use(w);
	const made_up_t *way = &w->way[use];
	const time_t lasts = now.tv_sec - w->since;
	const bool dead = way->loses >= 1000 && w->rate;
	w->seconds[use]++;
	w->lost += way->loses;

	if(way->loses < 1000 && w->rate && lasts % LOSS_TIME == 0 && w->rate * LOSS_TIME >= LOSS_PACKETS) {
		w->result.sent = w->rate * LOSS_TIME;
		w->result.lost = w->result.sent * (w->lost / LOSS_TIME) / 1000;
		w->lost = 0;
		w->result.took = LOSS_TIME;
		w->result.at = now.tv_sec;
	}

	relay_view_t v = {
		.direct = w->direct,
		.family_busy = w->family_busy,
		.silent = dead && lasts >= (w->c.trial ? LOSS_SILENT_START : LOSS_SILENT),
		.unanswered = !use && w->unanswered,
		.answered = !dead && w->rate && !w->nobody && lasts >= LOSS_SETTLE,
		.usable = use && way->answers && (way->allowed || use == HUB),
		.result = w->result.at ? &w->result : NULL,
		.rtt = w->result.at ? way->rtt : -1,
	};

	for(int i = NEAR; i <= OTHER && !v.candidate && w->c.asking; i++) {
		if(w->way[i].allowed && w->way[i].answers && !tried(w, i)) {
			v.candidate = &w->node[i];
		}
	}

	if(w->direct && w->way[HUB].answers && !tried(w, HUB)) {
		v.hub = &w->node[HUB];
	}

	for(int i = NEAR; i <= OTHER; i++) {
		v.waiting |= w->way[i].allowed && w->way[i].takes_time && !tried(w, i);
	}

	const bool was_asking = w->c.asking;
	const relay_step_t step = relay_choose(&w->c, &v);

	// Probes, and the time until its MTU is known, begin when we ask
	for(int i = NEAR; i <= OTHER; i++) {
		if(was_asking && w->way[i].takes_time && !--w->way[i].takes_time) {
			w->way[i].answers = true;
		}
	}

	w->steps[step]++;

	if(in_use(w) != use) {
		memset(&w->result, 0, sizeof(w->result));
		w->since = now.tv_sec;
		w->lost = 0;
	}

	return step;
}

static void run(world_t *w, int seconds) {
	memset(w->steps, 0, sizeof(w->steps));
	memset(w->seconds, 0, sizeof(w->seconds));

	while(seconds-- > 0) {
		second(w);
	}
}

static int until(world_t *w, relay_step_t step, int limit) {
	for(int s = 1; s <= limit; s++) {
		if(second(w) == step) {
			return s;
		}
	}

	return -1;
}

// Nothing is wrong: our data never leaves the way the map says
static void test_good_way_stays(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = LOSS_LIMIT * 10 - 1;
	run(&w, 86400);
	assert_int_equal(86400, w.steps[RELAY_STAY]);
	assert_int_equal(86400, w.seconds[MAP]);
}

static void test_leaves_a_lossy_way(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 200;
	w.way[NEAR].loses = 20;
	assert_within(until(&w, RELAY_TRY, 60), 30, 40);
	assert_int_equal(NEAR, in_use(&w));
	assert_within(until(&w, RELAY_KEEP, 60), 30, 31);
	assert_int_equal(NEAR, in_use(&w));

	// A day: it looks at the old way now and then, and comes back
	run(&w, 86400);
	assert_true(w.seconds[NEAR] > 86400 * 95 / 100);
	assert_true(w.steps[RELAY_TRY] >= 24 && w.steps[RELAY_TRY] <= 30);

	// The old way is good again
	w.way[MAP].loses = 0;
	run(&w, LOSS_WAIT_MAX + 60);
	assert_int_equal(MAP, in_use(&w));
	assert_int_equal(1, w.steps[RELAY_KEEP]);
	run(&w, 86400);
	assert_int_equal(86400, w.seconds[MAP]);
}

// Not better, much slower, or as bad: back, and the other one gets its trial
static void test_a_bad_stop_is_not_kept(void **state) {
	(void)state;
	const made_up_t bad[] = {{150, 100, true, true, 0}, {20, 400, true, true, 0}, {1000, 100, true, true, 0}};

	for(size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
		world_t w = new_world();
		w.way[MAP].loses = 80;
		w.way[NEAR] = bad[i];
		assert_true(until(&w, RELAY_TRY, 60) > 0);
		assert_int_equal(NEAR, in_use(&w));
		assert_within(until(&w, RELAY_UNDO, 60), 1, 31);
		assert_int_equal(MAP, in_use(&w));

		w.way[OTHER].allowed = true;
		assert_true(until(&w, RELAY_TRY, 60) > 0);
		assert_int_equal(OTHER, in_use(&w));
		assert_true(until(&w, RELAY_KEEP, 60) > 0);
	}
}

// Two that are no good: then rest, longer and longer
static void test_rests_after_tries(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = w.way[NEAR].loses = w.way[OTHER].loses = 90;
	w.way[OTHER].allowed = true;
	run(&w, 86400);
	assert_int_equal(0, w.steps[RELAY_KEEP]);
	assert_true(w.steps[RELAY_TRY] <= 60);
	assert_true(w.seconds[MAP] > 86400 * 95 / 100);
}

// The only one there is has failed: it gets no other trial before the pause is over, and that grows
static void test_rests_with_one_stop(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = w.way[NEAR].loses = 90;
	assert_true(until(&w, RELAY_UNDO, 200) > 0);
	assert_within(until(&w, RELAY_TRY, 7200), LOSS_WAIT, LOSS_WAIT + 60);
	run(&w, 86400);
	assert_within(w.steps[RELAY_TRY], 20, 30);
}

// One that falls asleep every ten minutes: it is left each time, and tried less and less often
static void test_stop_sleeps_often(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 90;
	int tries = 0;

	for(int s = 0; s < 86400; s++) {
		w.way[NEAR].answers = s / 300 % 2;
		tries += second(&w) == RELAY_TRY;
	}

	assert_within(tries, 24, 4 * 24);
}

// One without UDPRelay = yes gets nothing, however good it is; nor does one that does not answer
static void test_only_allowed_ones(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 90;
	w.way[NEAR].answers = false;
	run(&w, 86400);
	assert_int_equal(86400, w.seconds[MAP]);
	assert_int_equal(0, w.steps[RELAY_TRY]);

	// It answers now: soon enough
	w.way[NEAR].answers = true;
	assert_within(until(&w, RELAY_TRY, 200), 1, RELAY_ASK_AGAIN + LOSS_TIME + RELAY_ASK);
}

// The hub needs no line, but twice the loss, and it is the last choice
static void test_hub_comes_last(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[NEAR].allowed = false;
	w.way[MAP].loses = 99;
	run(&w, 7200);
	assert_int_equal(7200, w.seconds[MAP]);
	w.way[MAP].loses = 100;
	w.way[HUB].rtt = 120;
	assert_true(until(&w, RELAY_TRY, 200) > 0);
	assert_int_equal(HUB, in_use(&w));

	w = new_world();
	w.way[MAP].loses = 100;
	assert_true(until(&w, RELAY_TRY, 200) > 0);
	assert_int_equal(NEAR, in_use(&w));
}

// Nothing arrives at all: another way soon. A look at the dead way costs data: once an hour, from the start.
static void test_silent_way(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 1000;
	w.way[NEAR].rtt = 900;
	assert_within(until(&w, RELAY_TRY, 60), LOSS_SILENT, LOSS_SILENT + RELAY_ASK + 1);
	assert_true(until(&w, RELAY_KEEP, 60) > 0);
	assert_within(until(&w, RELAY_TRY, 7200), LOSS_WAIT_MAX, LOSS_WAIT_MAX + LOSS_TIME);
	run(&w, 86400);
	assert_within(w.seconds[MAP], 1, 25 * (LOSS_SILENT_START + 1));
}

// It carries too little for a result, but it is answered: that is better than before. Neither is no reason to stay.
static void test_silent_way_little_data(void **state) {
	(void)state;

	for(int works = 0; works < 2; works++) {
		world_t w = new_world();
		w.rate = 1;
		w.way[MAP].loses = 1000;
		w.way[NEAR].loses = works ? 0 : 1000;
		assert_true(until(&w, RELAY_TRY, 60) > 0);
		const int s = until(&w, works ? RELAY_KEEP : RELAY_UNDO, 200);
		assert_within(s, works ? LOSS_TRIAL : LOSS_SILENT_START, works ? LOSS_TRIAL : LOSS_SILENT_START);
	}
}

// The first connect to a node, and no answer. One node at home is tried, once an hour, and never the hub.
static void test_first_data_unanswered(void **state) {
	(void)state;

	for(int nobody = 0; nobody < 2; nobody++) {
		world_t w = new_world();
		w.rate = 1;
		w.unanswered = true;
		w.nobody = nobody;
		w.way[OTHER].allowed = true;
		assert_within(until(&w, RELAY_TRY, 60), RELAY_ASK, RELAY_ASK + 2);
		assert_int_equal(NEAR, in_use(&w));

		if(!nobody) {
			assert_int_equal(LOSS_TRIAL, until(&w, RELAY_KEEP, 200));
			run(&w, 3000);
			assert_int_equal(NEAR, in_use(&w));
			continue;
		}

		assert_true(until(&w, RELAY_UNDO, 200) > 0);
		run(&w, 4 * (LOSS_WAIT_MAX + 60));
		assert_int_equal(4, w.steps[RELAY_TRY]);
		assert_int_equal(0, w.seconds[HUB] + w.seconds[OTHER]);

		// It was a guess: when it is known that nothing arrives, that does not have to wait
		assert_int_equal(MAP, in_use(&w));
		w.way[MAP].loses = 1000;
		w.unanswered = false;
		w.since = now.tv_sec;
		assert_within(until(&w, RELAY_TRY, 60), LOSS_SILENT, LOSS_SILENT + RELAY_ASK + 2);
	}

	// None is allowed: the hub is no choice, and it does not have to wait either, whenever that begins
	for(int more = 0; more < RELAY_ASK_MAX + RELAY_ASK_AGAIN; more += 5) {
		world_t w = new_world();
		w.rate = 1;
		w.unanswered = w.nobody = true;
		w.way[NEAR].allowed = false;
		run(&w, 7200 + more);
		assert_int_equal(7200 + more, w.seconds[MAP]);
		w.way[MAP].loses = 1000;
		w.unanswered = false;
		w.since = now.tv_sec;
		assert_within(until(&w, RELAY_TRY, 60), LOSS_SILENT, LOSS_SILENT + RELAY_ASK + 2);
		assert_int_equal(HUB, in_use(&w));
	}
}

// The first one is dead, too. TCP has nearly stopped by now, nobody notices that again: the next one at once.
static void test_silent_way_next_stop(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = w.way[NEAR].loses = 1000;
	w.way[OTHER].allowed = true;
	assert_true(until(&w, RELAY_TRY, 60) > 0);
	assert_true(until(&w, RELAY_UNDO, 60) > 0);
	w.rate = 0;
	assert_within(until(&w, RELAY_TRY, 60), RELAY_ASK, RELAY_ASK + 2);
	assert_int_equal(OTHER, in_use(&w));

	// But not if the way works again meanwhile
	w = new_world();
	w.way[MAP].loses = w.way[NEAR].loses = 1000;
	w.way[OTHER].allowed = true;
	assert_true(until(&w, RELAY_TRY, 60) > 0);
	assert_true(until(&w, RELAY_UNDO, 60) > 0);
	w.way[MAP].loses = 0;
	run(&w, 7200);
	assert_int_equal(7200, w.seconds[MAP]);
}

// One that we have not used needs 11 s until its MTU is known, the hub needs none. Home goes first all the same.
static void test_home_before_hub(void **state) {
	(void)state;

	for(int loses = 200; loses <= 1000; loses += 800) {
		world_t w = new_world();
		w.way[MAP].loses = loses;
		w.way[NEAR].answers = false;
		w.way[NEAR].takes_time = 11;
		assert_true(until(&w, RELAY_TRY, 100) > 0);
		assert_int_equal(NEAR, in_use(&w));

		// It does not come at all: the hub, but not before the time for it is over
		w = new_world();
		w.way[MAP].loses = loses;
		w.way[NEAR].answers = false;
		w.way[NEAR].takes_time = 9999;
		assert_within(until(&w, RELAY_TRY, 100), LOSS_TIME + RELAY_ASK_MAX, LOSS_TIME + RELAY_ASK_MAX + 1);
		assert_int_equal(HUB, in_use(&w));
	}
}

// The stop falls asleep, in its trial and later
static void test_stop_dies(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 90;
	assert_true(until(&w, RELAY_TRY, 60) > 0);
	w.way[NEAR].answers = false;
	assert_int_equal(1, until(&w, RELAY_UNDO, 5));
	assert_int_equal(MAP, in_use(&w));
	w.way[NEAR].answers = true;
	assert_true(until(&w, RELAY_KEEP, 7200) > 0);
	w.way[NEAR].answers = false;
	assert_int_equal(1, until(&w, RELAY_LEAVE, 5));
	assert_int_equal(MAP, in_use(&w));

	// It answers, but passes nothing on any more
	w.way[NEAR].answers = true;
	assert_true(until(&w, RELAY_KEEP, 7200) > 0);
	w.way[NEAR].loses = 1000;
	w.since = now.tv_sec;
	assert_within(until(&w, RELAY_LEAVE, 60), 1, LOSS_SILENT);
}

// No direct way. Shorter by a quarter and by 20 ms, or nothing; a time that is not known is not shorter
static void test_far(void **state) {
	(void)state;
	const struct {
		int before, over, loses;
		bool keep;
	} cases[] = {
		{300, 225, 0, true}, {300, 226, 0, false}, {60, 40, 0, true}, {60, 41, 0, false}, {30, 11, 0, false},
		{300, 100, RELAY_WORSE, true}, {300, 100, RELAY_WORSE + 2, false}, {300, -1, 0, false}, {-1, 5, 0, false},
	};

	for(size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		world_t w = new_world();
		w.direct = false;
		w.way[MAP].rtt = cases[i].before;
		w.way[NEAR].rtt = cases[i].over;
		w.way[NEAR].loses = cases[i].loses;
		assert_within(until(&w, RELAY_TRY, 200), RELAY_NO_DIRECT, RELAY_NO_DIRECT + 40);
		assert_true(until(&w, cases[i].keep ? RELAY_KEEP : RELAY_UNDO, 40) > 0);

		if(cases[i].keep) {
			// It stays as long as there is no direct way, and goes back to one
			run(&w, 86400);
			assert_int_equal(86400, w.seconds[NEAR]);
			w.direct = true;
			assert_true(until(&w, RELAY_TRY, 60) > 0);
			assert_int_equal(MAP, in_use(&w));
			assert_true(until(&w, RELAY_KEEP, 60) > 0);
		}
	}
}

// The other address family goes first, but does not hold it up for ever
static void test_family_first(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 200;
	w.family_busy = true;
	assert_within(until(&w, RELAY_TRY, 400), RELAY_FAMILY, RELAY_FAMILY + 40);
}

// Few packets, as when typing: no result, no trial
static void test_little_data(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 200;
	w.rate = LOSS_RATE - 1;
	run(&w, 86400);
	assert_int_equal(86400, w.seconds[MAP]);
}

// Loss that comes and goes: fewer than 4 changes an hour
static void test_flapping(void **state) {
	(void)state;

	for(int period = 10; period <= 600; period += 10) {
		world_t w = new_world();
		int changes = 0;

		for(int s = 0; s < 86400; s++) {
			const int before = in_use(&w);
			w.way[MAP].loses = s / period % 2 ? 250 : 0;
			w.way[NEAR].loses = s / period % 2 ? 0 : 250;
			second(&w);
			changes += in_use(&w) != before;
		}

		assert_true(changes < 4 * 24);
	}
}

// Packets that do not fit the stop: it is left, and stays left for a while
static void test_misfit(void **state) {
	(void)state;
	world_t w = new_world();
	w.way[MAP].loses = 90;
	w.node[NEAR].minmtu = 1000;
	w.node[NEAR].status.udp_confirmed = true;
	assert_true(until(&w, RELAY_KEEP, 100) > 0);
	node_t to = {.relay_choice = w.c};
	assert_true(&w.node[NEAR] == relay_for(&to, 1000));
	assert_false(to.relay_choice.misfit);
	node_t *none = relay_for(&to, 1001);
	assert_null(none);
	w.c = to.relay_choice;
	assert_int_equal(1, until(&w, RELAY_LEAVE, 5));
	run(&w, LOSS_HOLD - 1);
	assert_int_equal(LOSS_HOLD - 1, w.seconds[MAP]);

	to.relay_choice.over = &w.node[NEAR];
	w.node[NEAR].status.udp_confirmed = false;
	none = relay_for(&to, 100);
	assert_null(none);
}

static void test_a_freed_node_is_forgotten(void **state) {
	(void)state;
	static node_t gone, stays;
	node_t n = {.relay_choice = {.over = &gone, .trial = true}};
	relay_forget(&n, &gone);
	assert_null(n.relay_choice.over);
	assert_false(n.relay_choice.trial);

	n = (node_t) {
		.relay_choice = {.over = &stays, .before = &gone, .trial = true}
	};
	relay_forget(&n, &gone);
	assert_null(n.relay_choice.before);

	n = (node_t) {
		.relay_choice = {.over = &stays, .tried = {&gone, &stays}, .tries = 2}
	};
	relay_forget(&n, &gone);
	assert_ptr_equal(&stays, n.relay_choice.over);
	assert_null(n.relay_choice.tried[0]);
	assert_ptr_equal(&stays, n.relay_choice.tried[1]);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_good_way_stays),
		cmocka_unit_test(test_leaves_a_lossy_way),
		cmocka_unit_test(test_a_bad_stop_is_not_kept),
		cmocka_unit_test(test_rests_after_tries),
		cmocka_unit_test(test_rests_with_one_stop),
		cmocka_unit_test(test_stop_sleeps_often),
		cmocka_unit_test(test_only_allowed_ones),
		cmocka_unit_test(test_hub_comes_last),
		cmocka_unit_test(test_silent_way),
		cmocka_unit_test(test_silent_way_little_data),
		cmocka_unit_test(test_first_data_unanswered),
		cmocka_unit_test(test_silent_way_next_stop),
		cmocka_unit_test(test_home_before_hub),
		cmocka_unit_test(test_stop_dies),
		cmocka_unit_test(test_far),
		cmocka_unit_test(test_family_first),
		cmocka_unit_test(test_little_data),
		cmocka_unit_test(test_flapping),
		cmocka_unit_test(test_misfit),
		cmocka_unit_test(test_a_freed_node_is_forgotten),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
