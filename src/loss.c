/*
    loss.c -- how many of our data packets reach a neighbour by UDP, and how many of its reach us

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

/*
   Only the receiver knows what was lost. Each end counts, per address family, the data packets it
   sent by UDP straight to the other one, if they are for that one, and those that came from it that
   way. The UDP probes, which are sent anyway, carry the first total, and their answers the second.
   Two pairs of totals give the loss between them. So a lost probe costs nothing but time.

   Data only: probes are lost on purpose when they look for the MTU. What a neighbour passes on
   to somebody else is not counted by either end, because it cannot check the seal of it. What is
   counted as received has passed the check of its seal and its number, and came from where the
   neighbour's own sealed probes come from.

   The pair's count (loss_pair_*) is the other one: the data of two nodes for each other, over whatever
   way, nodes in between included. A result never spans a change of the way as far as we choose it.

   loss_choose() decides by these results which of two families goes first; path_order.c does it.
*/

#include "system.h"

#include "connection.h"
#include "logger.h"
#include "loss.h"
#include "netutl.h"
#include "node.h"

int loss_limit = LOSS_LIMIT;

loss_way_t *loss_way(node_t *n, int family) {
	return family == AF_INET ? &n->loss[0] : family == AF_INET6 ? &n->loss[1] : NULL;
}

static void restart(loss_meter_t *m, uint32_t sent, uint32_t got) {
	m->sent0 = sent;
	m->got0 = got;
	m->since = now.tv_sec;
}

/* Two totals of the same moment: sent by the one end, received by the other */
void loss_report(loss_meter_t *m, uint32_t sent, uint32_t got) {
	const uint32_t more_sent = sent - m->sent0;
	const uint32_t more_got = got - m->got0;

	/* An end that started again counts from 0: then one of these is huge. More arrived than was sent: a few
	   can have been under way when the last totals were taken, but not more. */
	if(!m->since || more_sent > INT32_MAX || more_got > INT32_MAX || more_got > more_sent + more_sent / 8 + 16) {
		restart(m, sent, got);
		return;
	}

	const time_t took = now.tv_sec - m->since;

	if(more_sent >= LOSS_PACKETS && took >= LOSS_TIME) {
		m->sent = more_sent;
		m->lost = more_got < more_sent ? more_sent - more_got : 0;
		m->took = (uint32_t)took;
		m->at = now.tv_sec;
		restart(m, sent, got);
	} else if(took >= LOSS_STALE) {
		restart(m, sent, got);
	}
}

static void put(uint8_t *to, uint32_t value) {
	value = htonl(value);
	memcpy(to, &value, sizeof(value));
}

static uint32_t get(const uint8_t *from) {
	uint32_t value;
	memcpy(&value, from, sizeof(value));
	return ntohl(value);
}

/* Our probe to n in this family says how much data we have sent it that way */
void loss_fill_probe(node_t *n, int family, uint8_t *probe) {
	const loss_way_t *way = loss_way(n, family);

	if(way) {
		probe[LOSS_MARK] = LOSS_IN_PROBE;
		put(probe + LOSS_SENT, way->sent);
	}
}

/* n's probe: its answer, which is made of it, says how much data has arrived */
void loss_probe_h(node_t *n, const sockaddr_t *from, uint8_t *probe, size_t len) {
	loss_way_t *way = from ? loss_way(n, from->sa.sa_family) : NULL;

	if(!way) {
		return;
	}

	/* What came from its new address before this probe was not counted. A total that jumps makes the other end
	   begin its measurement again, as we do. */
	if(sockaddrcmp(&way->from, from)) {
		way->from = *from;
		way->got ^= 0x80000000;
	}

	way->heard = now.tv_sec;

	if(len < LOSS_END || probe[LOSS_MARK] != LOSS_IN_PROBE) {
		return;
	}

	loss_report(&way->from_it, get(probe + LOSS_SENT), way->got);
	probe[LOSS_MARK] = LOSS_IN_ANSWER;
	put(probe + LOSS_GOT, way->got);
}

/* n's answer has the total of our probe and its own of the same moment */
void loss_answer_h(node_t *n, const sockaddr_t *from, const uint8_t *answer, size_t len) {
	loss_way_t *way = from ? loss_way(n, from->sa.sa_family) : NULL;

	if(way && len >= LOSS_END && answer[LOSS_MARK] == LOSS_IN_ANSWER) {
		loss_report(&way->to_it, get(answer + LOSS_SENT), get(answer + LOSS_GOT));
	}
}

static bool comes_from(const node_t *n, const sockaddr_t *from) {
	const loss_way_t *way = &n->loss[from->sa.sa_family == AF_INET6];
	return way->from.sa.sa_family == from->sa.sa_family && !sockaddrcmp(&way->from, from);
}

static bool heard_at(const node_t *n, const sockaddr_t *from) {
	return comes_from(n, from) && n->status.reachable && n->options >> 24 >= 4
	       && now.tv_sec - n->loss[from->sa.sa_family == AF_INET6].heard < LOSS_HEARD;
}

/* Which node sent us a sealed probe from this address lately? Enough to pass on what it brings, which is sealed for
   somebody else, but not to send it anything there: a probe can have been forwarded by anybody. */
node_t *loss_heard_at(node_t *likely, const sockaddr_t *from) {
	if(from->sa.sa_family != AF_INET && from->sa.sa_family != AF_INET6) {
		return NULL;
	}

	if(likely && heard_at(likely, from)) {
		return likely;
	}

	for splay_each(node_t, n, &node_tree) {
		if(n != myself && heard_at(n, from)) {
			return n;
		}
	}

	return NULL;
}

/* Data for us, checked, came by UDP from this address. n is the node we suppose there, if any. */
void loss_received(node_t *n, const sockaddr_t *from) {
	if(from->sa.sa_family != AF_INET && from->sa.sa_family != AF_INET6) {
		return;
	}

	node_t *neighbour = n && comes_from(n, from) ? n : NULL;

	/* A relay whose address we do not believe. We know its probes, and we have a connection with it. */
	if(!neighbour) {
		for list_each(connection_t, c, &connection_list) {
			if(c->node && c->node != myself && comes_from(c->node, from)) {
				neighbour = c->node;
				break;
			}
		}
	}

	if(neighbour) {
		loss_way(neighbour, from->sa.sa_family)->got++;
	}
}

uint32_t loss_permille(const loss_meter_t *m) {
	return m->sent ? (uint32_t)((uint64_t)m->lost * 1000 / m->sent) : 0;
}

static loss_step_t undo(loss_choice_t *c, time_t wait) {
	c->prefer = c->before;
	c->trial = false;
	c->ended = now.tv_sec;
	c->hold = c->again = now.tv_sec + wait;
	return LOSS_UNDO;
}

/* Is the family on trial better than the one it stands for? The one listed first need only be good. */
static bool better(const loss_choice_t *c, const loss_meter_t *m, bool listed_first, int rtt) {
	const uint32_t loses = loss_permille(m);

	if(listed_first && loses < (uint32_t)loss_limit * 10) {
		return true;
	}

	return loses * 2 <= c->left && loses + LOSS_BETTER <= c->left
	       && (rtt <= 0 || c->left_rtt <= 0 || rtt <= c->left_rtt + c->left_rtt / 2 + LOSS_SLOWER);
}

/* Once a second. first: the family listed first, used: the one our data takes, -1: neither. The caller
   lets c->prefer go first when this returns anything but LOSS_STAY. During a trial our data goes by the
   family on trial as soon as it answers: only data shows what gets lost, probes are too few. */
loss_step_t loss_choose(loss_choice_t *c, loss_way_t way[2], int first, int used, const int rtt[2]) {
	const int preferred = c->prefer ? c->prefer - 1 : first;

	if(loss_limit <= 0) {
		const bool turned = c->prefer || c->trial;
		memset(c, 0, sizeof(*c));
		return turned ? LOSS_UNDO : LOSS_STAY;
	}

	if(c->trial) {
		const time_t lasts = now.tv_sec - c->began;

		if(used != preferred) {
			return lasts >= LOSS_ANSWER ? undo(c, c->wait) : LOSS_STAY;
		}

		const loss_meter_t *m = &way[used].to_it;

		if(!m->at) {
			return lasts >= LOSS_TRIAL ? undo(c, LOSS_HOLD) : LOSS_STAY;
		}

		if(!better(c, m, used == first, rtt[used])) {
			return undo(c, c->wait);
		}

		c->trial = false;
		c->ended = now.tv_sec;
		c->hold = now.tv_sec + LOSS_HOLD;
		c->again = now.tv_sec + c->wait;
		return LOSS_KEEP;
	}

	/* The preferred one is down: the order sees to that */
	if(used < 0 || used != preferred || now.tv_sec < c->hold) {
		return LOSS_STAY;
	}

	const loss_meter_t *m = &way[used].to_it;

	if(!m->at || now.tv_sec - m->at > LOSS_FRESH || m->sent < m->took * LOSS_RATE) {
		return LOSS_STAY;
	}

	const bool loses = loss_permille(m) >= (uint32_t)loss_limit * 10;

	if(!loses && !(c->prefer && now.tv_sec >= c->again)) {
		return LOSS_STAY;
	}

	const int other = !used;
	const bool soon = c->ended && now.tv_sec - c->ended < LOSS_CALM;
	c->wait = soon ? MIN(c->wait * 2, LOSS_WAIT_MAX) : LOSS_WAIT;
	c->before = c->prefer;
	c->prefer = other == first ? 0 : 1 + other;
	c->trial = true;
	c->began = now.tv_sec;
	c->left = loss_permille(m);
	c->left_rtt = rtt[used];
	memset(&way[other].to_it, 0, sizeof(way[other].to_it));
	return LOSS_TRY;
}

/* a comes before b, both are numbers of packets or totals of them, which may overflow */
static bool before(uint32_t a, uint32_t b) {
	return (int32_t)(a - b) < 0;
}

/* A new session: its numbers begin at 0, at both ends. What an older one counted cannot reach us any more,
   it is sealed with that one's key. */
void loss_pair_reset(node_t *n) {
	memset(&n->loss_pair, 0, sizeof(n->loss_pair));
}

/* The node that our data for n went over is gone. The next data begins a new measurement. */
void loss_pair_forget(node_t *n, const node_t *over) {
	loss_pair_t *p = &n->loss_pair;

	if(p->over == over) {
		p->over = NULL;
		p->silent = p->told_way = false;
		p->rtts = 0;
		memset(&p->to_it, 0, sizeof(p->to_it));
	}
}

static uint32_t now_ms(void) {
	return (uint32_t)now.tv_sec * 1000 + (uint32_t)now.tv_usec / 1000;
}

/* The receiver sends a record when a data packet arrives, and names the highest number it has. We know when we
   sent that one, so this is a round trip, although no probe goes over other nodes. */
static void measure_rtt(node_t *n, uint32_t number) {
	loss_pair_t *p = &n->loss_pair;

	for(uint32_t i = p->marks; i && p->marks - i < LOSS_MARKS; i--) {
		const loss_mark_t *mark = &p->mark[(i - 1) % LOSS_MARKS];

		if(!before(number, mark->number)) {
			if(!before(mark->number, p->changed)) {
				const uint32_t ms = now_ms() - mark->ms;
				p->rtt[p->rtts++ % LOSS_RTTS] = ms;
				logger(DEBUG_TRAFFIC, LOG_INFO, "Our data to %s and what it told about it took %"PRIu32" ms (number %"PRIu32", sent as %"PRIu32" or up to %d ms later)", n->name, ms, number, mark->number, LOSS_MARK_TIME);
			}

			return;
		}
	}
}

/* The round trip time of our data on the way of now, in ms: the median of the last ones, or -1 */
int loss_pair_rtt(const node_t *n) {
	const loss_pair_t *p = &n->loss_pair;
	const uint32_t count = MIN(p->rtts, LOSS_RTTS);
	uint32_t sorted[LOSS_RTTS];

	for(uint32_t i = 0; i < count; i++) {
		uint32_t k = i;

		for(; k && sorted[k - 1] > p->rtt[i]; k--) {
			sorted[k] = sorted[k - 1];
		}

		sorted[k] = p->rtt[i];
	}

	return count ? (int)sorted[count / 2] : -1;
}

/* From now on we wait for a record */
static void begin_waiting(loss_pair_t *p) {
	p->recorded = p->chance = now.tv_sec;
	p->since = p->late = p->chances = p->in_chance = 0;
	p->silent = false;
}

/* Our own data for n has left us with this number. over: the node it was handed to, family AF_UNSPEC: by TCP.
   Every number that is missed here was no data, or never left. */
void loss_pair_sent(node_t *n, const node_t *over, int family, uint32_t number) {
	loss_pair_t *p = &n->loss_pair;

	if(p->over != over || p->family != family) {
		p->over = over;
		p->family = family;
		p->changed = number;
		p->changed_at = now.tv_sec;
		/* If we were quiet, there is nothing on its way that could answer an older packet. When n has told us
		   something, we have better signs than one packet, which can be n that repeats itself. */
		p->settled = !p->told && now.tv_sec - p->last >= LOSS_SETTLE ? now.tv_sec : now.tv_sec + LOSS_SETTLE;
		p->told_way = false;
		p->got_changed = p->got;
		begin_waiting(p);
		p->rtts = 0;
		memset(&p->to_it, 0, sizeof(p->to_it));
	}

	if(now.tv_sec - p->last >= (p->silent ? LOSS_PAUSE_SILENT : LOSS_PAUSE)) {
		begin_waiting(p);
	}

	p->last = now.tv_sec;
	p->since++;
	p->late += now.tv_sec - p->recorded >= LOSS_LATE;

	if(++p->in_chance >= LOSS_SILENT_PACKETS && now.tv_sec - p->chance >= LOSS_COUNT_TIME) {
		p->chances++;
		p->in_chance = 0;
		p->chance = now.tv_sec;
	}

	if(number != p->next) {
		loss_gap_t *gap = &p->gap[p->gaps++ % LOSS_GAPS];
		gap->first = p->next;
		gap->count = number - p->next;
		p->others += gap->count;
	}

	p->next = number + 1;

	if(!p->marks || now_ms() - p->mark[(p->marks - 1) % LOSS_MARKS].ms >= LOSS_MARK_TIME) {
		loss_mark_t *mark = &p->mark[p->marks++ % LOSS_MARKS];
		mark->number = number;
		mark->ms = now_ms();
	}
}

/* How many of the numbers before this one were data of ours. False: too long ago to tell. */
static bool data_before(const loss_pair_t *p, uint32_t number, uint32_t *data) {
	if(!before(number, p->next)) {
		*data = p->next - p->others;
		return true;
	}

	uint32_t others = p->others;

	for(uint32_t i = p->gaps; i && p->gaps - i < LOSS_GAPS; i--) {
		const loss_gap_t *gap = &p->gap[(i - 1) % LOSS_GAPS];

		if(before(gap->first, number)) {
			others -= before(gap->first + gap->count, number) ? 0 : gap->first + gap->count - number;
			*data = number - others;
			return true;
		}

		others -= gap->count;
	}

	*data = number - others;
	return p->gaps <= LOSS_GAPS;
}

/* n's data for us in the last 30 to 40 seconds */
static uint32_t got_lately(const loss_pair_t *p) {
	const time_t past = now.tv_sec / 10 - p->slot_at;
	uint32_t sum = 0;

	for(int i = 0; i + past < LOSS_SLOTS; i++) {
		sum += p->slot[i];
	}

	return sum;
}

/* Data of n for us, checked. True: it is time to tell n how much has arrived. */
bool loss_pair_received(node_t *n) {
	loss_pair_t *p = &n->loss_pair;

	/* The newest is slot[0] */
	for(time_t past = MIN(now.tv_sec / 10 - p->slot_at, LOSS_SLOTS); past > 0; past--) {
		memmove(p->slot + 1, p->slot, sizeof(p->slot) - sizeof(*p->slot));
		p->slot[0] = 0;
	}

	p->slot_at = now.tv_sec / 10;
	p->slot[0]++;
	p->got_at = now.tv_sec;
	p->got++;

	/* This can still answer what took the way before */
	if(now.tv_sec < p->settled) {
		p->got_changed = p->got;
	}

	return n->options >> 24 >= LOSS_PAIR_VERSION && p->got - p->got_told >= LOSS_COUNT_PACKETS
	       && now.tv_sec - p->told_at >= LOSS_COUNT_TIME;
}

void loss_pair_fill(node_t *n, uint8_t *record) {
	loss_pair_t *p = &n->loss_pair;
	put(record, n->sptps.inseqno);
	put(record + 4, p->got);
	p->got_told = p->got;
	p->told_at = now.tv_sec;
}

/* n tells how much of our data has arrived */
void loss_pair_count_h(node_t *n, const uint8_t *record, size_t len) {
	loss_pair_t *p = &n->loss_pair;

	if(len < LOSS_COUNT_SIZE) {
		return;
	}

	const uint32_t next = get(record);

	/* A number we have not sent yet, or an older record that was overtaken */
	if(before(n->sptps.outseqno, next) || before(next, p->told)) {
		return;
	}

	p->told = next;

	/* Nothing that took the way of now has arrived yet */
	if(!before(p->changed, next)) {
		return;
	}

	p->told_way = true;
	p->busy = got_lately(p);
	begin_waiting(p);
	measure_rtt(n, next - 1);
	uint32_t sent;

	if(now.tv_sec - p->changed_at >= LOSS_SETTLE && data_before(p, next, &sent)) {
		loss_report(&p->to_it, sent, get(record + 4));
	}
}

/* We send, now, and n knows PKT_COUNT, but no record comes: this way is dead, or the one back.
   n tells after 50 packets and 10 seconds, so with little data a record can be far away, and one that n sent can get
   lost. So one of these must be true as well:
   - enough was sent for a record, some of it late enough to bring it, and n's own data has nearly stopped,
   - less was sent, and nothing at all comes from n any more, which had sent us data before,
   - so many records are missing that they cannot all have got lost: all that a stream in one direction shows. */
bool loss_pair_silent(node_t *n) {
	loss_pair_t *p = &n->loss_pair;

	if(n->options >> 24 < LOSS_PAIR_VERSION || !p->over
	                || now.tv_sec - p->last >= (p->silent ? LOSS_PAUSE_SILENT : LOSS_PAUSE)) {
		return p->silent = false;
	}

	const bool dried = p->since >= LOSS_SILENT_PACKETS && got_lately(p) * LOSS_DRIED <= p->busy;
	const bool stopped = now.tv_sec - p->got_at >= LOSS_SILENT;

	p->silent = now.tv_sec - p->recorded >= LOSS_SILENT
	            && ((p->busy && p->late >= LOSS_SILENT_LATE && (dried || stopped)) || p->chances >= LOSS_SILENT_CHANCES);
	return p->silent;
}

/* The same when n has never told us anything, as at the first connect to it: a few packets, and nothing comes back, or
   nothing any more: it began over the node on the map's way. Data that nobody answers looks like this too. */
bool loss_pair_unanswered(const node_t *n) {
	const loss_pair_t *p = &n->loss_pair;
	return n->options >> 24 >= LOSS_PAIR_VERSION && p->over && !p->told && now.tv_sec - p->got_at >= LOSS_SILENT
	       && p->late >= LOSS_SILENT_LATE && now.tv_sec - p->recorded >= LOSS_SILENT && now.tv_sec - p->last < LOSS_PAUSE;
}

/* n's data comes since ours took this way: some of it answers ours */
bool loss_pair_answered(const node_t *n) {
	const loss_pair_t *p = &n->loss_pair;
	return p->over && now.tv_sec >= p->settled && p->got != p->got_changed;
}

/* The same for a way that our data has just begun to take, sooner. TCP can take half a minute to send its first packet
   there, so the time counts from that one. strict: also if n still sends a little, as one that waits for us does. */
bool loss_pair_silent_start(const node_t *n, bool strict) {
	const loss_pair_t *p = &n->loss_pair;

	if(!p->over || p->told_way || now.tv_sec - p->changed_at < LOSS_SILENT_START) {
		return false;
	}

	return p->since >= LOSS_SILENT_PACKETS || !loss_pair_answered(n)
	       || (strict && (p->got - p->got_changed) * LOSS_DRIED <= p->busy);
}

static int add(char *buf, size_t len, const char *what, const loss_meter_t *m) {
	if(!m->at) {
		return snprintf(buf, len, ",%s:-", what);
	}

	return snprintf(buf, len, ",%s:%"PRIu32"/%"PRIu32"/%ld", what, m->lost, m->sent, (long)(now.tv_sec - m->at));
}

/* For "tinc info": one word, "udp4,to:<lost>/<sent>/<seconds ago>,from:...", then the same for udp6, then the
   pair's: "all,way:<udp4, udp6 or tcp>:<over this node>,rtt:<ms>,to:...", or to:silent */
void loss_status(node_t *n, char *buf, size_t len) {
	size_t used = 0;
	buf[0] = 0;

	for(int i = 0; i < 2 && used < len; i++) {
		const loss_way_t *way = &n->loss[i];

		if(!way->to_it.since && !way->from_it.since) {
			continue;
		}

		used += snprintf(buf + used, len - used, "%s%s", used ? ";" : "", i ? "udp6" : "udp4");

		if(used < len) {
			used += add(buf + used, len - used, "to", &way->to_it);
		}

		if(used < len) {
			used += add(buf + used, len - used, "from", &way->from_it);
		}
	}

	loss_pair_t *p = &n->loss_pair;

	if(p->over && n->options >> 24 >= LOSS_PAIR_VERSION && used < len) {
		used += snprintf(buf + used, len - used, "%sall,way:%s:%s", used ? ";" : "",
		                 p->family == AF_INET ? "udp4" : p->family == AF_INET6 ? "udp6" : "tcp", p->over->name);

		if(used < len && loss_pair_rtt(n) >= 0) {
			used += snprintf(buf + used, len - used, ",rtt:%d", loss_pair_rtt(n));
		}

		if(used < len && loss_pair_silent(n)) {
			snprintf(buf + used, len - used, ",to:silent");
		} else if(used < len) {
			add(buf + used, len - used, "to", &p->to_it);
		}
	}

	if(!buf[0]) {
		snprintf(buf, len, "-");
	}
}
