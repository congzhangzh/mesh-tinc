/*
    relay_choice.c -- which node in between our own data for another one may take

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
   tinc sends to a node directly if it can, and over the nodes on its map if it cannot. Both can lose
   a lot while a third node, at the same home perhaps, reaches the other end well. If its host file here
   says UDPRelay = yes, our own data may go over it: every tinc passes on what is for somebody else.

   Decided is by the count for the pair (loss_pair_* in loss.c), with a trial by the real data as for the two
   address families. relay_choose() is the whole decision, and knows nothing of the network. Only our own
   data takes the choice, never what we pass on, so nothing can go in circles.
*/

#include "system.h"

#include "connection.h"
#include "edge.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "path_order.h"
#include "relay_choice.h"
#include "tcp_holepunch.h"

static relay_step_t begin(relay_choice_t *c, const relay_view_t *v, node_t *over) {
	if(!c->tries) {
		const bool soon = c->ended && now.tv_sec - c->ended < LOSS_CALM;
		c->wait = soon ? MIN(c->wait * 2, LOSS_WAIT_MAX) : LOSS_WAIT;
	}

	c->before = c->over;
	c->over = over;
	c->misfit = c->still_silent = false;
	c->trial = true;
	c->began = now.tv_sec;
	c->left = v->silent ? 1000 : v->result ? loss_permille(v->result) : 0;
	c->left_rtt = v->rtt;
	return RELAY_TRY;
}

static bool was_dead(const relay_choice_t *c) {
	return c->reason == RELAY_SILENT || c->reason == RELAY_UNANSWERED;
}

/* A look at a way where nothing arrived costs real data: seldom, from the start */
static time_t look_back(const relay_choice_t *c) {
	return was_dead(c) ? LOSS_WAIT_MAX : c->wait;
}

static relay_step_t undo(relay_choice_t *c) {
	const bool more = c->over && c->tries < RELAY_TRIES;
	c->over = c->before;
	c->misfit = false;
	c->trial = false;

	/* Nobody is there to answer, it seems. This was a guess, so no other reason has to wait for it. */
	if(!c->over && c->reason == RELAY_UNANSWERED) {
		c->tries = 0;
		return RELAY_UNDO;
	}

	c->ended = now.tv_sec;
	c->again = now.tv_sec + c->wait;

	if(c->over) {
		c->again = now.tv_sec + look_back(c);
		c->hold = now.tv_sec + c->wait * 2 / 3; /* the way without a choice was no better just now */
	} else if(more) {
		/* The next one: at once if this is new, or if nothing else works. TCP hardly sends any more then, so nobody
		   would notice that again. */
		c->still_silent = c->reason == RELAY_SILENT;
		c->hold = now.tv_sec + (c->still_silent || c->wait <= LOSS_WAIT ? 0 : c->wait / 4);
	} else {
		c->hold = c->again;
	}

	if(!more) {
		c->tries = 0;
	}

	return RELAY_UNDO;
}

static bool better(const relay_choice_t *c, const relay_view_t *v) {
	const uint32_t loses = loss_permille(v->result);

	/* The way without a choice need only be good, and so does any way if the one before was dead */
	if((!c->over || was_dead(c)) && loses < (uint32_t)loss_limit * 10) {
		return true;
	}

	if(c->over && c->reason == RELAY_FAR) {
		return loses <= c->left + RELAY_WORSE && v->rtt >= 0 && c->left_rtt >= 0
		       && v->rtt + RELAY_SHORTER <= c->left_rtt && v->rtt * 4 <= c->left_rtt * 3;
	}

	return loses * 2 <= c->left && loses + LOSS_BETTER <= c->left
	       && (v->rtt < 0 || c->left_rtt < 0 || v->rtt <= c->left_rtt + c->left_rtt / 2 + LOSS_SLOWER / 1000);
}

/* The node in between does not work any more: at once the way without it, and another one if that is bad */
static relay_step_t leave(relay_choice_t *c) {
	c->tried[0] = c->over;
	c->tries = 1;
	c->hold = c->misfit ? now.tv_sec + LOSS_HOLD : now.tv_sec;
	c->again = now.tv_sec + c->wait / 4;    /* this one again */
	c->ended = now.tv_sec;
	c->over = NULL;
	c->misfit = false;
	return RELAY_LEAVE;
}

static relay_step_t keep(relay_choice_t *c) {
	c->trial = false;
	c->tries = 0;
	c->ended = now.tv_sec;
	c->hold = now.tv_sec + c->wait / 2;     /* longer each time when changes follow each other soon */
	c->again = now.tv_sec + look_back(c);
	return RELAY_KEEP;
}

static bool fresh(const loss_meter_t *m) {
	return m && now.tv_sec - m->at <= LOSS_FRESH && m->sent >= m->took * LOSS_RATE;
}

relay_step_t relay_choose(relay_choice_t *c, const relay_view_t *v) {
	if(v->direct) {
		c->no_direct = 0;
	} else if(!c->no_direct) {
		c->no_direct = now.tv_sec;
	}

	if(c->over && (!v->usable || c->misfit)) {
		return c->trial ? undo(c) : leave(c);
	}

	if(c->trial) {
		if(v->silent) {
			return undo(c);
		}

		if(!v->result) {
			if(now.tv_sec - c->began < LOSS_TRIAL) {
				return RELAY_STAY;
			}

			/* Too little data for a result, but it is answered, and it was not before */
			return c->over && was_dead(c) && v->answered ? keep(c) : undo(c);
		}

		if(!better(c, v)) {
			return undo(c);
		}

		return keep(c);
	}

	const uint32_t limit = (uint32_t)loss_limit * 10;
	const bool loses = fresh(v->result) && loss_permille(v->result) >= limit;

	if(c->over) {
		if(v->silent) {
			return leave(c);
		}

		/* It got worse, or it is time to see how the way without a choice is now */
		if(now.tv_sec < c->hold || !fresh(v->result) || !(loses || (c->reason == RELAY_FAR ? v->direct : now.tv_sec >= c->again))) {
			return RELAY_STAY;
		}

		return begin(c, v, NULL);
	}

	if(!loses) {
		c->lossy = 0;
	} else if(!c->lossy) {
		c->lossy = now.tv_sec;
	}

	/* Each one gets one trial until the pause is over, also if the loss stops in between */
	if(now.tv_sec >= c->again) {
		c->tries = 0;
	}

	if(v->answered) {
		c->still_silent = false;
	}

	relay_reason_t reason = RELAY_NONE;

	if(v->silent || c->still_silent) {
		reason = RELAY_SILENT;
	} else if(loses) {
		reason = v->family_busy && now.tv_sec - c->lossy < RELAY_FAMILY ? RELAY_NONE : RELAY_LOSES;
	} else if(fresh(v->result) && c->no_direct && now.tv_sec - c->no_direct >= RELAY_NO_DIRECT) {
		reason = RELAY_FAR;
	} else if(v->unanswered && now.tv_sec >= c->unanswered) {
		reason = RELAY_UNANSWERED;
	}

	if(reason == RELAY_NONE || now.tv_sec < c->hold) {
		c->asking = 0;
		return RELAY_STAY;
	}

	if(!c->asking) {
		c->asking = now.tv_sec;
	}

	const time_t asked = now.tv_sec - c->asking;
	node_t *next = v->candidate;

	/* It answers always: no reason to take it before the others had the time to do so */
	if(!next && v->hub && asked >= (v->waiting ? RELAY_ASK_MAX : RELAY_ASK) && (reason == RELAY_SILENT || (reason == RELAY_LOSES && loss_permille(v->result) >= limit * RELAY_HUB_LIMIT))) {
		next = v->hub;
	}

	if(!next) {
		if(asked >= RELAY_ASK_MAX) {
			/* No other one is left to try, or none answers at all */
			if(reason == RELAY_UNANSWERED) {
				c->unanswered = now.tv_sec + RELAY_ASK_AGAIN;
			} else {
				c->hold = MAX(c->tries ? c->again : 0, now.tv_sec + RELAY_ASK_AGAIN);
			}

			c->asking = 0;
			c->tries = 0;
			c->still_silent = false;
		}

		return RELAY_STAY;
	}

	if(asked < RELAY_ASK) {
		return RELAY_STAY;
	}

	begin(c, v, next);
	c->asking = 0;
	c->reason = reason;

	if(reason == RELAY_UNANSWERED) {
		c->unanswered = now.tv_sec + LOSS_WAIT_MAX;
	}

	c->tried[c->tries++] = next;
	return RELAY_TRY;
}

/* From here on: what the choice needs to know, and what comes of it */

static bool takes_udp(const node_t *n) {
	return n->status.reachable && n->status.sptps && n->via == n && path_engine_on(n) && path_udp_any(n)
	       && !((myself->options | n->options) & OPTION_TCPONLY);
}

/* It answers, and our larger packets fit: else a part of our data would go another way */
static bool answers(const node_t *n, const node_t *to) {
	const relay_choice_t *c = &to->relay_choice;
	return takes_udp(n) && n->status.udp_confirmed && n->mtuprobes < 0 && n->minmtu >= MAX(c->largest[0], c->largest[1]);
}

static bool allowed(const node_t *relay, const node_t *to) {
	return relay->udp_relay && relay != to && relay != myself && relay->options >> 24 >= LOSS_PAIR_VERSION && takes_udp(relay);
}

/* Do the map's addresses say that these two are at the same place? */
static bool same_place(const node_t *a, const node_t *b) {
	for splay_each(edge_t, e, &a->edge_tree) {
		for splay_each(edge_t, f, &b->edge_tree) {
			if(e->reverse && f->reverse && e->reverse->address.sa.sa_family == f->reverse->address.sa.sa_family
			                && e->reverse->address.sa.sa_family != AF_UNKNOWN
			                && !sockaddrcmp_noport(&e->reverse->address, &f->reverse->address)) {
				return true;
			}
		}
	}

	return false;
}

static bool was_tried(const relay_choice_t *c, const node_t *n) {
	for(int i = 0; i < c->tries; i++) {
		if(c->tried[i] == n) {
			return true;
		}
	}

	return false;
}

static node_t *best_candidate(const node_t *to) {
	const relay_choice_t *c = &to->relay_choice;
	node_t *best = NULL;
	bool best_near = false;

	for splay_each(node_t, n, &node_tree) {
		if(!allowed(n, to) || !answers(n, to) || was_tried(c, n)) {
			continue;
		}

		const bool nearby = same_place(n, to) || same_place(n, myself);

		if(!best || nearby > best_near || (nearby == best_near && n->udp_ping_rtt >= 0
		                                 && (best->udp_ping_rtt < 0 || n->udp_ping_rtt < best->udp_ping_rtt))) {
			best = n;
			best_near = nearby;
		}
	}

	return best;
}

/* Is there one that is allowed, was not tried, and has not answered our probes yet? */
static bool some_may_answer(const node_t *to) {
	for splay_each(node_t, n, &node_tree) {
		if(allowed(n, to) && !answers(n, to) && !was_tried(&to->relay_choice, n)) {
			return true;
		}
	}

	return false;
}

/* The node that our own data for this one goes over, NULL: no choice */
node_t *relay_for(node_t *to, size_t len) {
	relay_choice_t *c = &to->relay_choice;

	if(now.tv_sec - c->size_at >= RELAY_SIZE) {
		c->largest[1] = now.tv_sec - c->size_at < 2 * RELAY_SIZE ? c->largest[0] : 0;
		c->largest[0] = 0;
		c->size_at = now.tv_sec;
	}

	c->largest[0] = MAX(c->largest[0], len);

	if(!c->over || !c->over->status.udp_confirmed) {
		return NULL;
	}

	if(len > c->over->minmtu) {
		c->misfit = true;
		return NULL;
	}

	return c->over;
}

void relay_forget(node_t *n, const node_t *gone) {
	relay_choice_t *c = &n->relay_choice;

	if(c->over == gone || c->before == gone) {
		memset(c, 0, sizeof(*c));
	}

	for(int i = 0; i < RELAY_TRIES; i++) {
		if(c->tried[i] == gone) {
			c->tried[i] = NULL;
		}
	}
}

static void tick(node_t *n) {
	relay_choice_t *c = &n->relay_choice;
	const loss_pair_t *p = &n->loss_pair;

	if(n->status.reachable && !n->status.validkey) {
		return;
	}

	if(loss_limit <= 0 || !n->status.reachable || n->options >> 24 < LOSS_PAIR_VERSION
	                || !path_udp_any(n) || n->data_over_tcp || direct_path_data_over_tcp(n)
	                || ((myself->options | n->options) & OPTION_TCPONLY)) {
		if(c->over || c->asking) {
			memset(c, 0, sizeof(*c));
		}

		return;
	}

	const path_state_t *s = &n->path_state;
	node_t *hub = n->nexthop != n ? n->nexthop : NULL;

	/* Called once a second. A change of the way ends in loss_pair_forget(), so a result is never about another one. */
	const relay_view_t view = {
		.direct = n->status.udp_confirmed,
		.family_busy = s->choice.trial || (s->udp[0].up && s->udp[1].up && !s->choice.ended),
		.silent = c->trial ? loss_pair_silent_start(n, !c->over || c->reason != RELAY_SILENT) : loss_pair_silent(n),
		.unanswered = loss_pair_unanswered(n),
		.answered = loss_pair_answered(n),
		.usable = c->over && takes_udp(c->over) && c->over->status.udp_confirmed && (c->over == hub || allowed(c->over, n)),
		.result = p->over && p->to_it.at ? &p->to_it : NULL,
		.rtt = loss_pair_rtt(n),
		.candidate = c->asking ? best_candidate(n) : NULL,
		.waiting = c->asking && some_may_answer(n),
		.hub = c->asking && hub && hub != p->over && !was_tried(c, hub) && answers(hub, n) ? hub : NULL,
	};

	const node_t *was = c->over;
	const bool was_silent = view.silent;
	const relay_step_t step = relay_choose(c, &view);

	/* A node that we have no data for is not probed by itself */
	if(c->over) {
		try_tx(c->over, true);
	} else if(c->asking) {
		for splay_each(node_t, r, &node_tree) {
			if(allowed(r, n)) {
				try_tx(r, true);
			}
		}
	}

	if(step == RELAY_STAY) {
		return;
	}

	const uint32_t loses = view.result ? loss_permille(view.result) : 0;
	char result[64];

	if(was_silent) {
		snprintf(result, sizeof(result), "nothing arrives");
	} else if(view.result) {
		snprintf(result, sizeof(result), "%"PRIu32".%"PRIu32" %% lost, round trip %d ms", loses / 10, loses % 10, view.rtt);
	} else if(view.unanswered && !was) {
		snprintf(result, sizeof(result), "no answer");
	} else {
		snprintf(result, sizeof(result), "no result");
	}

	/* What was counted until now is about another way */
	if(c->over != was) {
		loss_pair_forget(n, p->over);
	}

	static const char *const what[] = {"", "trying", "staying with", "back to", "it does not work any more, back to"};
	logger(DEBUG_ALWAYS, LOG_NOTICE, "Our data to %s %s%s: %s; %s %s%s", n->name, was ? "over " : "as the map says", was ? was->name : "", result,
	       what[step], c->over ? "the way over " : "the map's way", c->over ? c->over->name : "");
}

void relay_choice_tick(void) {
	for splay_each(node_t, n, &node_tree) {
		if(n != myself) {
			tick(n);
		}
	}
}
