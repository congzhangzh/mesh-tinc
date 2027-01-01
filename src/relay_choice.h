#ifndef TINC_RELAY_CHOICE_H
#define TINC_RELAY_CHOICE_H

/*
    relay_choice.h -- header for relay_choice.c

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

#include "loss.h"

#define RELAY_TRIES 2                   /* nodes tried in a row */
#define RELAY_ASK 5                     /* seconds the allowed nodes have to answer our probes, the best one is tried then */
#define RELAY_ASK_MAX 30                /* and after so many without any answer we give up, */
#define RELAY_ASK_AGAIN 60              /* for so many */
#define RELAY_SIZE 60                   /* seconds: a node must be able to take our packets of this last time */
#define RELAY_NO_DIRECT 60              /* seconds without a direct way by UDP before we look for a nearer one */
#define RELAY_WORSE 10                  /* permille more may get lost on a way that is only shorter */
#define RELAY_SHORTER 20                /* ms: and it must be shorter by this and by a quarter */
#define RELAY_FAMILY 150                /* seconds the other address family has for its trial, which goes first */
#define RELAY_HUB_LIMIT 2               /* the node on the map's way is a choice from twice UDPLossLimit only */

typedef enum relay_reason_t {
	RELAY_NONE,
	RELAY_SILENT,                   /* our data goes out and nothing arrives */
	RELAY_LOSES,                    /* too much gets lost */
	RELAY_UNANSWERED,               /* our first data has no answer: is the way dead, or is nobody there to answer? */
	RELAY_FAR,                      /* no direct way, so it goes over the map's one */
} relay_reason_t;

/* The choice for our own data to one node */
typedef struct relay_choice_t {
	struct node_t *over;            /* it goes over this one, NULL: as without any choice */
	struct node_t *before;          /* where it went before the trial */
	bool trial;
	relay_reason_t reason;          /* why we left the way without a choice */
	uint32_t left;                  /* permille that got lost on the way the trial left */
	int left_rtt;                   /* and its round trip time in ms, -1: not known */
	time_t began, ended;            /* this trial, and the last one; 0: there was none */
	time_t asking;                  /* since when we probe the allowed nodes, 0: we do not */
	time_t hold;                    /* no trial before this */
	time_t again;                   /* when the way without a choice gets another trial */
	time_t wait;
	time_t no_direct;               /* since when there is no direct way, 0: there is one */
	time_t lossy;                   /* since when the way without a choice loses too much, 0: it does not */
	bool still_silent;              /* nothing arrived without a choice, and the first one tried was no better */
	size_t largest[2];              /* our largest packet since size_at, and in the RELAY_SIZE seconds before */
	time_t size_at;
	time_t unanswered;              /* no trial for that reason before this */
	bool misfit;                    /* c->over cannot take our larger packets */
	struct node_t *tried[RELAY_TRIES];
	int tries;
} relay_choice_t;

/* What the choice is made from, once a second */
typedef struct relay_view_t {
	bool direct;                    /* there is a direct way by UDP */
	bool family_busy;               /* the other address family has not had its trial yet */
	bool silent;                    /* nothing arrives: loss_pair_silent(), in a trial loss_pair_silent_start() */
	bool unanswered;                /* loss_pair_unanswered() */
	bool answered;                  /* loss_pair_answered() */
	bool waiting;                   /* an allowed node has not answered our probes yet */
	bool usable;                    /* c->over still answers, and may be used */
	const loss_meter_t *result;     /* of the way in use, NULL: none yet */
	int rtt;                        /* in ms, -1: not known */
	struct node_t *candidate;       /* the best allowed node that answers and was not tried */
	struct node_t *hub;             /* the node on the map's way, if it is another one */
} relay_view_t;

typedef enum relay_step_t {
	RELAY_STAY,
	RELAY_TRY,                      /* a trial of c->over begins, NULL: of the way without a choice */
	RELAY_KEEP,                     /* it is better */
	RELAY_UNDO,                     /* it is not: back to c->over */
	RELAY_LEAVE,                    /* the node in between does not work any more */
} relay_step_t;

struct node_t;

extern relay_step_t relay_choose(relay_choice_t *c, const relay_view_t *v);
extern struct node_t *relay_for(struct node_t *to, size_t len);
extern void relay_forget(struct node_t *n, const struct node_t *gone);
extern void relay_choice_tick(void);

#endif
