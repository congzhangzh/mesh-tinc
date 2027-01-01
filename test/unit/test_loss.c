#include "unittest.h"
#include "../../src/node.h"
#include "../../src/event.h"
#include "../../src/loss.h"

// The two totals of a way on which every fifth packet gets lost
static void add(uint32_t *sent, uint32_t *got, uint32_t packets) {
	*sent += packets;
	*got += packets - packets / 5;
}

static void test_result_needs_packets_and_time(void **state) {
	(void)state;
	loss_meter_t m = {0};
	uint32_t sent = 1000, got = 500;
	now.tv_sec = 100;
	loss_report(&m, sent, got);     // where it begins: what was before does not count
	assert_int_equal(0, m.at);

	// Many packets in a short time
	now.tv_sec += LOSS_TIME - 1;
	add(&sent, &got, LOSS_PACKETS * 5);
	loss_report(&m, sent, got);
	assert_int_equal(0, m.at);

	now.tv_sec += 1;
	loss_report(&m, sent, got);
	assert_int_equal(now.tv_sec, m.at);
	assert_int_equal(LOSS_PACKETS * 5, m.sent);
	assert_int_equal(LOSS_PACKETS, m.lost);

	// Few packets in a long time leave the last result as it is, and are forgotten
	const time_t at = m.at;

	for(int i = 0; i < 100; i++) {
		now.tv_sec += LOSS_STALE / 10;
		sent++;
		loss_report(&m, sent, got);
	}

	assert_int_equal(at, m.at);
	assert_int_equal(LOSS_PACKETS, m.lost);
}

static void test_totals_may_overflow(void **state) {
	(void)state;
	loss_meter_t m = {0};
	uint32_t sent = UINT32_MAX - 50, got = UINT32_MAX - 7;
	now.tv_sec = 100;
	loss_report(&m, sent, got);
	now.tv_sec += LOSS_TIME;
	add(&sent, &got, LOSS_PACKETS);
	loss_report(&m, sent, got);
	assert_int_equal(LOSS_PACKETS, m.sent);
	assert_int_equal(LOSS_PACKETS / 5, m.lost);
}

// An end that has started again, a total that jumps, and more received than sent: no result, a new beginning
static void test_impossible_totals_begin_again(void **state) {
	(void)state;
	const uint32_t bad[][2] = {
		{0, 1000}, {1000, 0}, {0, 0}, {2000, 1000 ^ 0x80000000}, {2000, 4000}, {1000, 1017},
	};

	for(size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
		loss_meter_t m = {0};
		now.tv_sec = 100;
		loss_report(&m, 1000, 1000);
		now.tv_sec += LOSS_TIME;
		loss_report(&m, bad[i][0], bad[i][1]);
		assert_int_equal(0, m.at);

		// From there on it measures as ever
		uint32_t sent = bad[i][0], got = bad[i][1];
		add(&sent, &got, LOSS_PACKETS);
		now.tv_sec += LOSS_TIME;
		loss_report(&m, sent, got);
		assert_int_equal(LOSS_PACKETS, m.sent);
		assert_int_equal(LOSS_PACKETS / 5, m.lost);
	}
}

// A few that were under way when the last totals were taken are no reason to begin again
static void test_late_packets_are_no_loss(void **state) {
	(void)state;
	loss_meter_t m = {0};
	now.tv_sec = 100;
	loss_report(&m, 1000, 990);
	now.tv_sec += LOSS_TIME;
	loss_report(&m, 1000 + LOSS_PACKETS, 1000 + LOSS_PACKETS);
	assert_int_equal(now.tv_sec, m.at);
	assert_int_equal(0, m.lost);
}

static sockaddr_t address(uint16_t port) {
	sockaddr_t sa = {0};
	sa.in.sin_family = AF_INET;
	sa.in.sin_addr.s_addr = htonl(0x7f000001);
	sa.in.sin_port = htons(port);
	return sa;
}

static void test_probe_and_answer(void **state) {
	(void)state;
	node_t a = {0}, b = {0};        // b as a sees it, and a as b sees it
	const sockaddr_t here = address(1), moved = address(2);
	uint8_t probe[18] = {0};
	now.tv_sec = 100;

	// An older tinc: its probe has no mark, and it repeats ours in its answer
	loss_probe_h(&a, &here, probe, sizeof(probe));
	assert_int_equal(0, probe[LOSS_MARK]);
	loss_fill_probe(&b, AF_INET, probe);
	loss_answer_h(&b, &here, probe, sizeof(probe));
	assert_int_equal(0, b.loss[0].to_it.since);

	b.loss[0].sent = 70000;
	loss_fill_probe(&b, AF_INET, probe);
	loss_received(&a, &here);
	loss_received(&a, &moved);      // not where its probes come from
	assert_int_equal(1, a.loss[0].got & INT32_MAX);
	loss_probe_h(&a, &here, probe, sizeof(probe));
	loss_answer_h(&b, &here, probe, sizeof(probe));
	assert_int_equal(70000, b.loss[0].to_it.sent0);
	assert_int_equal(a.loss[0].got, b.loss[0].to_it.got0);
	assert_int_equal(70000, a.loss[0].from_it.sent0);

	// What makes it a probe is untouched
	assert_int_equal(0, probe[12]);
	assert_int_equal(0, probe[13]);

	// One that is too short has no counts, whatever is in memory behind it
	const loss_way_t before = a.loss[0];
	uint8_t cut[18];
	memcpy(cut, probe, sizeof(cut));
	cut[LOSS_MARK] = LOSS_IN_PROBE;
	loss_probe_h(&a, &here, cut, LOSS_END - 1);
	assert_int_equal(LOSS_IN_PROBE, cut[LOSS_MARK]);
	assert_memory_equal(&before.from_it, &a.loss[0].from_it, sizeof(before.from_it));
	memset(&b.loss[0].to_it, 0, sizeof(b.loss[0].to_it));
	loss_answer_h(&b, &here, probe, LOSS_END - 1);
	assert_int_equal(0, b.loss[0].to_it.since);
	loss_answer_h(&b, &here, probe, LOSS_END);
	assert_int_equal(now.tv_sec, b.loss[0].to_it.since);

	// Its address changes: what came from there before is unknown, so both ends begin again
	now.tv_sec += LOSS_TIME;
	b.loss[0].sent += LOSS_PACKETS;
	loss_fill_probe(&b, AF_INET, probe);
	loss_probe_h(&a, &moved, probe, sizeof(probe));
	loss_answer_h(&b, &here, probe, sizeof(probe));
	assert_int_equal(0, a.loss[0].from_it.at);
	assert_int_equal(0, b.loss[0].to_it.at);
	assert_int_equal(now.tv_sec, b.loss[0].to_it.since);

	// The other family has seen nothing of it
	assert_int_equal(0, a.loss[1].got);
	assert_int_equal(0, b.loss[1].to_it.since);
}

// Whose packets for others do we pass on? Its last sealed probe came from there, and not long ago
static void test_heard_at(void **state) {
	(void)state;
	const sockaddr_t here = address(1), moved = address(2);
	uint8_t probe[18] = {0};
	node_t *n = new_node("heard");
	n->options = 4 << 24;
	n->status.reachable = true;
	node_add(n);
	now.tv_sec = 1000;
	assert_null(loss_heard_at(n, &here));
	loss_probe_h(n, &here, probe, sizeof(probe));
	assert_ptr_equal(n, loss_heard_at(n, &here));
	assert_ptr_equal(n, loss_heard_at(NULL, &here));
	assert_null(loss_heard_at(n, &moved));
	now.tv_sec += LOSS_HEARD - 1;
	assert_ptr_equal(n, loss_heard_at(NULL, &here));
	now.tv_sec++;
	assert_null(loss_heard_at(n, &here));

	// From another port: only that one counts from now on
	loss_probe_h(n, &moved, probe, sizeof(probe));
	assert_ptr_equal(n, loss_heard_at(NULL, &moved));
	assert_null(loss_heard_at(NULL, &here));

	// It cannot say whom a packet is for, or it has gone
	n->options = 3 << 24;
	assert_null(loss_heard_at(n, &moved));
	n->options = 4 << 24;
	n->status.reachable = false;
	assert_null(loss_heard_at(n, &moved));
	node_del(n);
}

// Our session with a node: the test sends, loses and reports, and knows the truth
typedef struct session_t {
	node_t n;                       // as we see it
	uint32_t next_there, got;       // what it would tell
	uint32_t data, lost;            // since the beginning
	uint32_t dice;
} session_t;

static const node_t relay_one = {0}, relay_two = {0};

static session_t new_session(void) {
	session_t s = {0};
	s.n.options = LOSS_PAIR_VERSION << 24;
	s.dice = 1;
	return s;
}

static bool chance(session_t *s, uint32_t permille) {
	s->dice = s->dice * 1103515245 + 12345;
	return (s->dice >> 16) % 1000 < permille;
}

static void send_one(session_t *s, bool is_data, const node_t *over, int family, bool lose) {
	const uint32_t number = s->n.sptps.outseqno++;

	if(is_data) {
		loss_pair_sent(&s->n, over, family, number);
		s->data++;
		s->lost += lose;
	}

	if(!lose) {
		s->next_there = number + 1;
		s->got += is_data;
	}
}

static void tell(session_t *s, uint32_t next, uint32_t got) {
	uint8_t record[LOSS_COUNT_SIZE];
	node_t there = {0};
	there.sptps.inseqno = next;
	there.loss_pair.got = got;
	loss_pair_fill(&there, record);
	loss_pair_count_h(&s->n, record, sizeof(record));
}

// Probes and other records between the data, lost or not, change nothing: the result is exact, also when the
// record is late and much has been sent since, and when the numbers overflow
static void test_pair_counts_data_only(void **state) {
	(void)state;

	for(uint32_t start = 0; start < 2; start++) {
		session_t s = new_session();
		s.n.sptps.outseqno = s.n.loss_pair.next = s.n.loss_pair.told = start ? UINT32_MAX - 900 : 0;
		now.tv_sec = 1000;

		for(int i = 0; i < 100; i++) {
			send_one(&s, i % 3, &relay_one, AF_INET, false);
		}

		now.tv_sec += LOSS_SETTLE;
		tell(&s, s.next_there, s.got);
		assert_int_equal(now.tv_sec, s.n.loss_pair.to_it.since);

		for(int round = 0; round < 20; round++) {
			s.data = s.lost = 0;

			for(int i = 0; i < 2000; i++) {
				const bool is_data = !chance(&s, 100);
				send_one(&s, is_data, &relay_one, AF_INET, chance(&s, is_data ? 70 : 500));
			}

			send_one(&s, true, &relay_one, AF_INET, false);
			const uint32_t next = s.next_there, got = s.got, data = s.data, lost = s.lost;

			// Under way for a while
			for(int i = 0; i < 300; i++) {
				send_one(&s, !chance(&s, 100), &relay_one, AF_INET, false);
			}

			now.tv_sec += LOSS_TIME;
			tell(&s, next, got);
			assert_int_equal(now.tv_sec, s.n.loss_pair.to_it.at);
			assert_int_equal(lost, s.n.loss_pair.to_it.lost);
			assert_int_equal(data, s.n.loss_pair.to_it.sent);
			tell(&s, s.next_there, s.got);
			memset(&s.n.loss_pair.to_it, 0, sizeof(s.n.loss_pair.to_it));
			tell(&s, s.next_there, s.got);
		}
	}
}

// The newest that arrived is a probe, and more probes follow before the next data
static void test_pair_record_ends_between_probes(void **state) {
	(void)state;

	for(int arrived = 0; arrived <= 5; arrived++) {
		session_t s = new_session();
		now.tv_sec = 1000;

		for(int i = 0; i < 100; i++) {
			send_one(&s, true, &relay_one, AF_INET, false);
		}

		for(int i = 0; i < 5; i++) {
			send_one(&s, false, NULL, 0, i >= arrived);
		}

		send_one(&s, true, &relay_one, AF_INET, true);
		now.tv_sec += LOSS_SETTLE;
		tell(&s, s.next_there, s.got);
		assert_int_equal(100, s.n.loss_pair.to_it.sent0);
	}
}

// Packets of the way before may still arrive for a moment: a measurement does not begin with them
static void test_pair_waits_after_a_change(void **state) {
	(void)state;
	session_t s = new_session();
	now.tv_sec = 1000;
	send_one(&s, true, &relay_one, AF_INET, false);
	send_one(&s, true, &relay_one, AF_INET, false);
	now.tv_sec += LOSS_SETTLE - 1;
	tell(&s, s.next_there, s.got);
	assert_int_equal(0, s.n.loss_pair.to_it.since);
	now.tv_sec++;
	tell(&s, s.next_there, s.got);
	assert_int_equal(now.tv_sec, s.n.loss_pair.to_it.since);
}

// Too much was sent since: no result, and no wrong one
static void test_pair_record_is_too_late(void **state) {
	(void)state;
	session_t s = new_session();
	now.tv_sec = 1000;
	send_one(&s, true, &relay_one, AF_INET, false);
	send_one(&s, true, &relay_one, AF_INET, false);
	const uint32_t next = s.next_there, got = s.got;

	for(int i = 0; i < LOSS_GAPS; i++) {
		send_one(&s, false, NULL, 0, false);
		send_one(&s, true, &relay_one, AF_INET, false);
	}

	now.tv_sec += LOSS_SETTLE;
	session_t later = s;
	tell(&later, next, got);        // all gaps are remembered
	assert_int_equal(now.tv_sec, later.n.loss_pair.to_it.since);
	assert_int_equal(2, later.n.loss_pair.to_it.sent0);
	send_one(&s, false, NULL, 0, false);
	send_one(&s, true, &relay_one, AF_INET, false);
	tell(&s, next, got);
	assert_int_equal(0, s.n.loss_pair.to_it.since);
	tell(&s, s.next_there, s.got);
	assert_int_equal(now.tv_sec, s.n.loss_pair.to_it.since);
}

// The way changes in the middle of a measurement: what the old one lost is not held against the new one
static void test_pair_result_is_for_one_way(void **state) {
	(void)state;
	const struct {
		const node_t *over;
		int family;
	} ways[] = {{&relay_one, AF_INET}, {&relay_one, AF_INET6}, {&relay_one, AF_UNSPEC}, {&relay_two, AF_UNSPEC}};
	session_t s = new_session();
	now.tv_sec = 1000;

	for(size_t i = 0; i < sizeof(ways) / sizeof(*ways); i++) {
		const bool bad = i % 2 == 0;

		for(int second = 0; second < LOSS_TIME + LOSS_SETTLE + LOSS_COUNT_TIME; second++) {
			const time_t at = s.n.loss_pair.to_it.at;

			for(int k = 0; k < 20; k++) {
				send_one(&s, k % 7, ways[i].over, ways[i].family, bad && k % 5 == 4);

				if(!k) {
					// The last one that arrived took the way before
					tell(&s, s.next_there, s.got);
				} else if(k == 1 && !second) {
					assert_int_equal(0, s.n.loss_pair.to_it.at);
				}
			}

			now.tv_sec++;
			tell(&s, s.next_there, s.got);

			if(s.n.loss_pair.to_it.at && s.n.loss_pair.to_it.at != at) {
				assert_int_equal(bad, s.n.loss_pair.to_it.lost > 0);
			}
		}

		assert_int_not_equal(0, s.n.loss_pair.to_it.at);
	}
}

static void test_pair_bad_records(void **state) {
	(void)state;
	session_t s = new_session();
	now.tv_sec = 1000;

	for(int i = 0; i < 100; i++) {
		send_one(&s, true, &relay_one, AF_INET, false);
	}

	now.tv_sec += LOSS_SETTLE;
	const loss_pair_t untouched = s.n.loss_pair;
	uint8_t record[LOSS_COUNT_SIZE] = {0, 0, 0, 50, 0, 0, 0, 50};
	loss_pair_count_h(&s.n, record, sizeof(record) - 1);
	tell(&s, 101, 100);             // a number that was never sent
	assert_memory_equal(&untouched, &s.n.loss_pair, sizeof(untouched));
	tell(&s, 100, 100);
	const loss_pair_t told = s.n.loss_pair;
	assert_int_equal(100, told.to_it.sent0);
	tell(&s, 50, 50);               // overtaken by the last one
	assert_memory_equal(&told, &s.n.loss_pair, sizeof(told));
}

// b's end of a conversation: it counts, tells, and answers. Both ways can lose, and ours can be dead.
typedef struct talk_t {
	session_t s;
	uint32_t there_got, there_told;
	time_t there_told_at;
	uint32_t loss, back_loss;       // permille
	bool dead;
} talk_t;

static talk_t new_talk(uint32_t loss, uint32_t back_loss) {
	now.tv_sec = 100000;
	return (talk_t) {
		.s = new_session(), .loss = loss, .back_loss = back_loss
	};
}

static void say(talk_t *t, bool answered) {
	const bool lose = t->dead || chance(&t->s, t->loss);
	send_one(&t->s, true, &relay_one, AF_INET, lose);

	if(lose) {
		return;
	}

	t->there_got++;

	if(answered && !chance(&t->s, t->back_loss)) {
		loss_pair_received(&t->s.n);
	}

	if(t->there_got - t->there_told >= LOSS_COUNT_PACKETS && now.tv_sec - t->there_told_at >= LOSS_COUNT_TIME) {
		t->there_told = t->there_got;
		t->there_told_at = now.tv_sec;

		if(!chance(&t->s, t->back_loss)) {
			tell(&t->s, t->s.next_there, t->there_got);
		}
	}
}

// Seconds of this time in which it was called silent
static int talk(talk_t *t, int seconds, int rate, bool answered) {
	int silent = 0;

	while(seconds-- > 0) {
		now.tv_sec++;

		for(int i = 0; i < rate; i++) {
			say(t, answered);
		}

		silent += loss_pair_silent(&t->s.n);
	}

	return silent;
}

// Our way is dead, and TCP tries again after 0.2, 0.4, 0.8 ... seconds. Returns when that was noticed.
static int backs_off(talk_t *t, int limit, bool repeats) {
	const time_t died = now.tv_sec;
	double next = 0.2;
	t->dead = true;

	for(int second = 0; second <= limit; second++) {
		now.tv_sec = died + second;

		for(; next <= second; next = next * 2 + 0.2) {
			say(t, true);

			// A download: it is b that hears nothing and sends again, and we answer
			if(repeats) {
				loss_pair_received(&t->s.n);
			}
		}

		if(loss_pair_silent(&t->s.n)) {
			return second;
		}
	}

	return -1;
}

static void test_pair_tcp_goes_silent(void **state) {
	(void)state;
	const int rates[] = {500, 30, 8};

	for(size_t i = 0; i < sizeof(rates) / sizeof(*rates); i++) {
		for(int before = 90; before < 110; before++) {
			talk_t t = new_talk(0, 0);
			assert_int_equal(0, talk(&t, before, rates[i], true));
			const int noticed = backs_off(&t, 60, false);
			assert_true(noticed >= LOSS_SILENT - 12 && noticed <= LOSS_SILENT + 2);

			// Its next packet is far away: that is no end of the silence, but there is one
			now.tv_sec = t.s.n.loss_pair.last + LOSS_PAUSE_SILENT - 1;
			assert_true(loss_pair_silent(&t.s.n));
			now.tv_sec++;
			assert_false(loss_pair_silent(&t.s.n));
			say(&t, true);
			assert_false(loss_pair_silent(&t.s.n));
		}
	}
}

static void test_pair_download_goes_silent(void **state) {
	(void)state;

	for(int before = 90; before < 110; before++) {
		talk_t t = new_talk(0, 0);
		assert_int_equal(0, talk(&t, before, 500, true));
		const int noticed = backs_off(&t, 60, true);
		// b still sends a little, so what came before has to leave the slots first
		assert_true(noticed >= LOSS_SILENT - 12 && noticed <= LOSS_SLOTS * 10);
	}
}

// The first connect to a node: when Linux sends its SYNs, before 6.5 and since
static void test_pair_first_connect(void **state) {
	(void)state;
	const struct {
		int at[12], noticed;
	} syn[] = {
		{{0, 1, 3, 7, 15, 31, 63, -1}, 31},
		{{0, 1, 2, 3, 4, 5, 7, 11, 19, 35, 67, -1}, 35},
	};

	for(size_t i = 0; i < sizeof(syn) / sizeof(*syn); i++) {
		// 0: no answer, or one to the first packet, 1: now and then, 2: n has told us something long ago, 3: n sent us data long ago, but was told nothing
		for(int answer = 0; answer < 4; answer++) {
			talk_t t = new_talk(0, 0);

			if(answer == 2) {
				talk(&t, 60, 10, false);
			} else if(answer == 3) {
				talk(&t, 4, 10, true);
			}

			now.tv_sec += 1000;
			t.dead = true;
			const time_t began = now.tv_sec;

			for(int second = 0, next = 0; second < 60; second++) {
				now.tv_sec = began + second;

				if(second == syn[i].at[next]) {
					next++;
					say(&t, true);

				}

				if((answer == 1 && second % 20 == 2) || (answer == 0 && !second)) {
					loss_pair_received(&t.s.n);
				}

				assert_int_equal((answer == 0 || answer == 3) && second >= syn[i].noticed, loss_pair_unanswered(&t.s.n));
				assert_false(loss_pair_silent(&t.s.n));
			}
		}
	}
}

// The answer to the one packet that took a new way counts, however soon it comes. In a flow it can be an older one's.
static void test_pair_answer_on_a_new_way(void **state) {
	(void)state;

	for(int quiet = 0; quiet < 2 * LOSS_SETTLE; quiet++) {
		talk_t t = new_talk(0, 0);
		talk(&t, 4, 10, true);
		now.tv_sec += quiet;
		send_one(&t.s, true, &relay_two, AF_INET, false);
		assert_false(loss_pair_answered(&t.s.n));
		loss_pair_received(&t.s.n);
		now.tv_sec += LOSS_SETTLE;
		assert_int_equal(quiet >= LOSS_SETTLE, loss_pair_answered(&t.s.n));
		loss_pair_received(&t.s.n);
		assert_true(loss_pair_answered(&t.s.n));
	}
}

// A transfer ends, and what was sent last is too young for a record: nothing is wrong
static void test_pair_end_is_not_silent(void **state) {
	(void)state;

	for(int after = 1; after < LOSS_COUNT_TIME; after++) {
		talk_t t = new_talk(0, 0);
		talk(&t, 60, 500, true);

		while(t.s.n.loss_pair.recorded != now.tv_sec) {
			talk(&t, 1, 500, true);
		}

		talk(&t, after, 500, true);

		for(int i = 0; i < 2 * LOSS_PAUSE_SILENT; i++, now.tv_sec++) {
			assert_false(loss_pair_silent(&t.s.n));
		}
	}
}

// Poor ways, quiet ones, and those in one direction only are no dead ones
static void test_pair_not_silent(void **state) {
	(void)state;
	const int rates[] = {1, 5, 50};

	for(size_t i = 0; i < sizeof(rates) / sizeof(*rates); i++) {
		for(int answered = 0; answered < 2; answered++) {
			talk_t t = new_talk(400, 400);
			assert_true(talk(&t, 6 * 3600, rates[i], answered) <= 6 * 3600 / 500);
			t = new_talk(100, 100);
			assert_int_equal(0, talk(&t, 6 * 3600, rates[i], answered));
		}
	}

	// Much, then a key now and then, then nothing, and again
	talk_t t = new_talk(0, 0);

	for(int i = 0; i < 100; i++) {
		assert_int_equal(0, talk(&t, 47 + i, 300, true));

		for(int k = 0; k < 40; k++) {
			assert_int_equal(0, talk(&t, 1, 1, true));
			now.tv_sec += i % 7;
		}

		now.tv_sec += i * 10;
	}
}

// A stream in one direction: only the missing records tell
static void test_pair_stream_goes_silent(void **state) {
	(void)state;
	talk_t t = new_talk(0, 0);
	talk(&t, 100, 50, false);
	t.dead = true;
	const int silent = talk(&t, 200, 50, false);
	const int longest = (LOSS_SILENT_CHANCES + 1) * LOSS_COUNT_TIME;
	assert_true(silent >= 200 - longest && silent <= 200 - longest + 2 * LOSS_COUNT_TIME);

	// An older node does not tell anything: that says nothing
	t.s.n.options = (LOSS_PAIR_VERSION - 1) << 24;
	assert_false(loss_pair_silent(&t.s.n));
	t.s.n.options = LOSS_PAIR_VERSION << 24;
	assert_true(loss_pair_silent(&t.s.n));

	// Another way begins without that, and only what took it shows that it works
	const uint32_t old = t.s.n.sptps.outseqno;
	send_one(&t.s, true, &relay_two, AF_INET, true);
	assert_false(loss_pair_silent(&t.s.n));
	tell(&t.s, old, 1);
	assert_false(t.s.n.loss_pair.told_way);
	tell(&t.s, t.s.n.sptps.outseqno, 1);
	assert_true(t.s.n.loss_pair.told_way);
}

// The first seconds on another way. It counts from our first packet there, which can come late.
static void test_pair_new_way(void **state) {
	(void)state;

	for(int strict = 0; strict < 2; strict++) {
		talk_t t = new_talk(0, 0);
		talk(&t, 60, 30, true);
		loss_pair_forget(&t.s.n, &relay_one);
		now.tv_sec += 25;
		assert_false(loss_pair_silent_start(&t.s.n, strict));
		session_t *s = &t.s;
		send_one(s, true, &relay_two, AF_INET, true);

		// What answers the old way
		loss_pair_received(&s->n);
		now.tv_sec += LOSS_SETTLE;
		assert_false(loss_pair_answered(&s->n));
		now.tv_sec += LOSS_SILENT_START - LOSS_SETTLE - 1;
		assert_false(loss_pair_silent_start(&s->n, strict));
		now.tv_sec++;
		assert_true(loss_pair_silent_start(&s->n, strict));

		// A packet now and then: an answer, or the other end repeats itself
		loss_pair_received(&s->n);
		assert_true(loss_pair_answered(&s->n));
		assert_int_equal(strict, loss_pair_silent_start(&s->n, strict));

		// Enough for a record, but there is none
		for(int i = 0; i < LOSS_SILENT_PACKETS; i++) {
			send_one(s, true, &relay_two, AF_INET, true);
		}

		assert_true(loss_pair_silent_start(&s->n, strict));
		tell(s, s->n.sptps.outseqno, 1);
		assert_false(loss_pair_silent_start(&s->n, strict));
	}
}

// The node that our data went over is freed: nothing of ours points to it any more
static void test_pair_relay_is_freed(void **state) {
	(void)state;
	node_t *relay = new_node("relay"), *n = new_node("target"), *other = new_node("other");
	char text[256];
	now.tv_sec = 1000;
	n->options = other->options = LOSS_PAIR_VERSION << 24;
	node_add(relay);
	node_add(n);
	node_add(other);
	loss_pair_sent(n, relay, AF_INET, 0);
	loss_pair_sent(other, n, AF_INET, 0);
	loss_status(n, text, sizeof(text));
	assert_string_equal("all,way:udp4:relay,to:-", text);
	node_del(relay);
	assert_null(n->loss_pair.over);
	loss_status(n, text, sizeof(text));
	assert_string_equal("-", text);
	loss_status(other, text, sizeof(text));
	assert_string_equal("all,way:udp4:target,to:-", text);

	// The next data begins a new measurement
	now.tv_sec += 5;
	loss_pair_sent(n, other, AF_INET, 1);
	assert_int_equal(1, n->loss_pair.changed);
	assert_int_equal(now.tv_sec, n->loss_pair.changed_at);
	node_del(n);
	node_del(other);
}

// The time from sending the highest number that arrived to the record that names it. 1000 packets/s, 90 ms, and a tenth
// gets lost; then a way of 30 ms. Never too short, and at most LOSS_MARK_TIME too long.
static void test_pair_rtt(void **state) {
	(void)state;
	session_t s = new_session();
	uint32_t next[5000];
	const node_t *over = &relay_one;
	uint32_t rtt = 90;
	assert_int_equal(-1, loss_pair_rtt(&s.n));

	for(uint32_t ms = 0; ms < 5000; ms++) {
		now.tv_sec = 1000 + ms / 1000;
		now.tv_usec = ms % 1000 * 1000;

		if(ms == 1000) {
			over = &relay_two;
			rtt = 30;
		}

		send_one(&s, ms % 13, over, AF_INET, chance(&s, 100));

		if(ms == 1000) {
			assert_int_equal(-1, loss_pair_rtt(&s.n));
		}

		next[ms] = s.next_there;

		if((ms < 1000 || ms > 1000 + LOSS_SETTLE * 1000) && ms % 1000 > 200 && ms % 100 == 7 && next[ms - rtt] == ms - rtt + 1) {
			tell(&s, next[ms - rtt], 0);
			assert_true(loss_pair_rtt(&s.n) >= (int)rtt && loss_pair_rtt(&s.n) <= (int)rtt + LOSS_MARK_TIME);
		}
	}

	assert_true(s.n.loss_pair.rtts > LOSS_RTTS);

	// The median: one that took much longer changes nothing, nor does the order
	const uint32_t some[LOSS_RTTS] = {40, 900, 35, 30, 45};
	memcpy(s.n.loss_pair.rtt, some, sizeof(some));
	assert_int_equal(40, loss_pair_rtt(&s.n));

	// A record from before all that we remember says nothing, one from 3 seconds ago does
	assert_true((LOSS_MARKS - 1) * LOSS_MARK_TIME >= 3000);
	const uint32_t rtts = s.n.loss_pair.rtts;
	s.n.loss_pair.told = 0;
	s.n.loss_pair.changed = 0;
	tell(&s, 5, 0);
	assert_int_equal(rtts, s.n.loss_pair.rtts);
	now.tv_usec = 0;
}

static void test_pair_when_to_tell(void **state) {
	(void)state;
	node_t n = {0};
	uint8_t record[LOSS_COUNT_SIZE];
	now.tv_sec = 1000;
	n.options = (LOSS_PAIR_VERSION - 1) << 24;

	for(int i = 1; i < LOSS_COUNT_PACKETS * 2; i++) {
		assert_false(loss_pair_received(&n));   // it would not know what it is
	}

	n.options = LOSS_PAIR_VERSION << 24;
	assert_true(loss_pair_received(&n));
	loss_pair_fill(&n, record);

	// Enough, but too soon
	for(int i = 0; i < LOSS_COUNT_PACKETS * 3; i++) {
		now.tv_sec = 1000 + LOSS_COUNT_TIME - 1;
		assert_false(loss_pair_received(&n));
	}

	now.tv_sec++;
	assert_true(loss_pair_received(&n));
	loss_pair_fill(&n, record);

	// Late enough, but too few
	now.tv_sec += LOSS_COUNT_TIME * 10;

	for(int i = 1; i < LOSS_COUNT_PACKETS; i++) {
		assert_false(loss_pair_received(&n));
	}

	assert_true(loss_pair_received(&n));
}

// Two families to one node, IPv6 listed first. Each second, data goes by the one that is used, and
// the family on trial answers after a second, if it answers at all.
typedef struct world_t {
	loss_choice_t c;
	loss_way_t way[2];
	uint32_t got[2], rest[2];
	uint32_t lose[2];               // permille, by family
	int rtt[2];
	bool dead[2];
	uint32_t rate;
	int used;
	int tries, kept, undone;
	int seconds[2];                 // how long data went by each
} world_t;

#define LISTED 1

static void live(world_t *w, int seconds) {
	for(int i = 0; i < seconds; i++) {
		now.tv_sec++;
		const int wanted = w->c.prefer ? w->c.prefer - 1 : LISTED;

		if(!w->dead[wanted] && (!w->c.trial || now.tv_sec > w->c.began + 1)) {
			w->used = wanted;
		} else if(w->dead[w->used] && !w->dead[!w->used]) {
			w->used = !w->used;
		}

		const int u = w->used;
		w->seconds[u]++;
		w->way[u].sent += w->rate;
		w->rest[u] += w->rate * (1000 - w->lose[u]);
		w->got[u] += w->rest[u] / 1000;
		w->rest[u] %= 1000;

		if(now.tv_sec % 3 == 0 && !w->dead[u]) {
			loss_report(&w->way[u].to_it, w->way[u].sent, w->got[u]);
		}

		const loss_step_t step = loss_choose(&w->c, w->way, LISTED, w->used, w->rtt);
		w->tries += step == LOSS_TRY;
		w->kept += step == LOSS_KEEP;
		w->undone += step == LOSS_UNDO;
		assert_int_equal(w->tries, w->kept + w->undone + w->c.trial);
	}
}

static world_t begin(uint32_t lose4, uint32_t lose6) {
	now.tv_sec = 1000;
	loss_limit = LOSS_LIMIT;
	return (world_t) {
		.used = LISTED, .rate = 20, .lose = {lose4, lose6}, .rtt = {40000, 40000},
	};
}

static void test_no_trial_without_a_reason(void **state) {
	(void)state;
	world_t good = begin(0, 40);            // under the limit
	live(&good, 86400);
	assert_int_equal(0, good.tries);

	world_t quiet = begin(0, 300);          // too little data to judge by
	quiet.rate = 1;
	live(&quiet, 86400);
	assert_int_equal(0, quiet.tries);

	world_t off = begin(0, 300);
	loss_limit = 0;
	live(&off, 86400);
	assert_int_equal(0, off.tries);
	loss_limit = LOSS_LIMIT;
}

static void test_leaves_what_loses(void **state) {
	(void)state;

	for(uint32_t lose = 60; lose <= 300; lose += 60) {
		world_t w = begin(3, lose);
		live(&w, 120);
		assert_int_equal(1, w.kept);
		assert_int_equal(0, w.used);
	}

	// It is still bad each time it gets another trial: at most one trial per hour in the long run, under 3 % of the time
	world_t w = begin(3, 200);
	live(&w, 86400);
	assert_int_equal(1, w.kept);
	assert_true(w.tries >= 10 && w.tries <= 28);
	assert_int_equal(0, w.used);
	assert_true(w.seconds[1] >= 1 && w.seconds[1] <= 86400 * 3 / 100);
}

static void test_comes_back(void **state) {
	(void)state;
	world_t w = begin(3, 200);
	live(&w, 120);
	assert_int_equal(0, w.used);
	w.lose[1] = 10;
	live(&w, LOSS_WAIT_MAX + 120);
	assert_int_equal(1, w.used);
	assert_int_equal(0, w.c.prefer);
	const int tries = w.tries;
	live(&w, 86400);
	assert_int_equal(tries, w.tries);
}

static void test_not_worth_it(void **state) {
	(void)state;
	world_t both = begin(200, 200);
	live(&both, 86400);
	assert_int_equal(0, both.kept);
	assert_int_equal(0, both.c.prefer);
	assert_true(both.seconds[0] >= 1 && both.seconds[0] <= 86400 * 3 / 100);

	world_t little = begin(26, 54);         // half, but less than 3 points better
	live(&little, 7200);
	assert_int_equal(0, little.kept);

	world_t some = begin(60, 100);          // 4 points better, but far from half
	live(&some, 7200);
	assert_int_equal(0, some.kept);

	world_t slow = begin(0, 200);
	slow.rtt[0] = 40000 * 3 / 2 + LOSS_SLOWER + 1;
	live(&slow, 7200);
	assert_int_equal(0, slow.kept);

	world_t dead = begin(0, 200);           // no answer by IPv4
	dead.dead[0] = true;
	live(&dead, 86400);
	assert_int_equal(0, dead.kept);
	assert_int_equal(0, dead.seconds[0]);
	assert_true(dead.tries >= 10 && dead.tries <= 28);
}

static void test_a_way_dies(void **state) {
	(void)state;
	world_t w = begin(3, 200);              // the one on trial, in the middle of it

	while(!w.c.trial) {
		live(&w, 1);
	}

	live(&w, 10);
	assert_int_equal(0, w.used);
	w.dead[0] = true;
	live(&w, 2);
	assert_int_equal(1, w.used);
	assert_int_equal(1, w.undone);

	w = begin(3, 200);                      // the one we stayed on: the other one must do, without a trial
	live(&w, 120);
	assert_int_equal(1, w.kept);
	w.dead[0] = true;
	const int tries = w.tries;
	live(&w, 3600);
	assert_int_equal(tries, w.tries);
	assert_int_equal(1, w.used);
	w.dead[0] = false;
	live(&w, 3);
	assert_int_equal(0, w.used);
}

// Data stops in the middle of a trial: back, and no longer wait for it
static void test_data_stops(void **state) {
	(void)state;
	world_t w = begin(3, 200);

	while(!w.c.trial) {
		live(&w, 1);
	}

	live(&w, 5);
	w.rate = 0;
	live(&w, LOSS_TRIAL);
	assert_int_equal(1, w.undone);
	w.rate = 20;
	live(&w, LOSS_HOLD + 120);
	assert_int_equal(1, w.kept);
}

// Bad and good in turn, short and long: it must not run to and fro
static void test_changing_loss(void **state) {
	(void)state;

	for(int period = 10; period <= 7200; period = period * 3 / 2) {
		world_t w = begin(3, 0);

		for(int t = 0; t < 86400; t += period) {
			w.lose[1] = w.lose[1] ? 0 : 200;
			live(&w, period);
		}

		assert_true(w.tries >= 0 && w.tries <= 48);
	}
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_result_needs_packets_and_time),
		cmocka_unit_test(test_totals_may_overflow),
		cmocka_unit_test(test_impossible_totals_begin_again),
		cmocka_unit_test(test_late_packets_are_no_loss),
		cmocka_unit_test(test_probe_and_answer),
		cmocka_unit_test(test_heard_at),
		cmocka_unit_test(test_pair_counts_data_only),
		cmocka_unit_test(test_pair_record_ends_between_probes),
		cmocka_unit_test(test_pair_waits_after_a_change),
		cmocka_unit_test(test_pair_record_is_too_late),
		cmocka_unit_test(test_pair_result_is_for_one_way),
		cmocka_unit_test(test_pair_bad_records),
		cmocka_unit_test(test_pair_tcp_goes_silent),
		cmocka_unit_test(test_pair_download_goes_silent),
		cmocka_unit_test(test_pair_end_is_not_silent),
		cmocka_unit_test(test_pair_first_connect),
		cmocka_unit_test(test_pair_answer_on_a_new_way),
		cmocka_unit_test(test_pair_not_silent),
		cmocka_unit_test(test_pair_stream_goes_silent),
		cmocka_unit_test(test_pair_new_way),
		cmocka_unit_test(test_pair_rtt),
		cmocka_unit_test(test_pair_when_to_tell),
		cmocka_unit_test(test_pair_relay_is_freed),
		cmocka_unit_test(test_no_trial_without_a_reason),
		cmocka_unit_test(test_leaves_what_loses),
		cmocka_unit_test(test_comes_back),
		cmocka_unit_test(test_not_worth_it),
		cmocka_unit_test(test_a_way_dies),
		cmocka_unit_test(test_data_stops),
		cmocka_unit_test(test_changing_loss),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
