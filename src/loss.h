#ifndef TINC_LOSS_H
#define TINC_LOSS_H

/*
    loss.h -- header for loss.c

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

#include "net.h"

/* A result needs this many data packets, over at least so many seconds. What is not enough for
   one after LOSS_STALE seconds is forgotten: it says nothing about now. */
#define LOSS_PACKETS 200
#define LOSS_TIME 30
#define LOSS_STALE 600

/* Where the counts are in a probe and its answer. Bytes 0 to 2 are tinc's own, and 12 and 13 must
   stay zero: they make it a probe. An older tinc sends zeros here, and its answer repeats what
   the probe had: so the mark of an answer is another one. */
#define LOSS_MARK 3
#define LOSS_SENT 4
#define LOSS_GOT 8
#define LOSS_END 12
#define LOSS_IN_PROBE 0xC1
#define LOSS_IN_ANSWER 0xC2
#define LOSS_ASKED 0xC3                 /* in a question of ours without a count: it comes back as it is */

/* One direction: how many were sent and how many arrived, by two totals that only grow */
typedef struct loss_meter_t {
	uint32_t sent0, got0;           /* the totals when this measurement began */
	time_t since;                   /* and when that was, 0: there is none */
	uint32_t sent, lost;            /* the last result */
	uint32_t took;                  /* over so many seconds */
	time_t at;                      /* and when it was ready, 0: there is none */
} loss_meter_t;

/* So many seconds we pass on what comes from there, if it is not a confirmed address. A node sends a probe
   every 10 to 20 s to one that it uses. */
#define LOSS_HEARD 60

/* One hop by UDP in one address family: the data for the neighbour itself, whoever it comes from */
typedef struct loss_way_t {
	uint32_t sent, got;             /* our own totals */
	sockaddr_t from;                /* where its last sealed probe in this family came from */
	time_t heard;                   /* and when */
	loss_meter_t to_it, from_it;
} loss_way_t;

/* A pair of nodes: the data of the one for the other, whatever way it takes: by either family, by TCP, over
   other nodes. The numbers in the sealed packets say how many were sent, so the receiver only has to tell
   which number comes next and how many data packets arrived: a PKT_COUNT record of these two totals. */
#define LOSS_PAIR_VERSION 8             /* minor protocol version of a node that knows PKT_COUNT */
#define LOSS_COUNT_SIZE 8
#define LOSS_COUNT_PACKETS 50           /* a record follows so many new data packets, */
#define LOSS_COUNT_TIME 10              /* and at least so many seconds after the last one */
#define LOSS_SETTLE 2                   /* seconds in which packets of the way before may still arrive */
#define LOSS_GAPS 64                    /* so many times other records were sent between two data packets */

/* "Nothing arrives": see loss_pair_silent(). A TCP connection nearly stops when its way dies, and doubles the time
   between two packets each time, so there are few of them to judge by. */
#define LOSS_SILENT 30                  /* seconds without a record, while we send, */
#define LOSS_SILENT_START 20            /* and on a way that is new */
#define LOSS_SILENT_PACKETS 100         /* so many must have led to a record */
#define LOSS_LATE (LOSS_COUNT_TIME + LOSS_SETTLE)       /* seconds: what we send later than this could have led to one, */
#define LOSS_SILENT_LATE 2              /* and so many packets did not */
#define LOSS_DRIED 10                   /* its data fell to a tenth */
#define LOSS_SILENT_CHANCES 8           /* so many records are not lost in a row */
#define LOSS_PAUSE 30                   /* seconds without data: what comes then is a new beginning, */
#define LOSS_PAUSE_SILENT 60            /* and this long for a way that is silent */
#define LOSS_SLOTS 4                    /* the last 30 s, and the 10 s of now */

#define LOSS_MARKS 320                  /* send times we remember: 3 s of them, a full line can take that long */
#define LOSS_MARK_TIME 10               /* so many ms apart or more: this much too long can a round trip time be */
#define LOSS_RTTS 5                     /* the median of so many, on this way */

typedef struct loss_mark_t {
	uint32_t number, ms;
} loss_mark_t;

typedef struct loss_gap_t {
	uint32_t first, count;
} loss_gap_t;

typedef struct loss_pair_t {
	/* Our data to it */
	const struct node_t *over;      /* the way it takes: the next node by UDP, or by TCP, */
	int family;                     /* and the address family, AF_UNSPEC: TCP */
	uint32_t next;                  /* the number after that of our last data packet */
	uint32_t others;                /* so many of the numbers before were no data: probes, keys, PKT_COUNT */
	loss_gap_t gap[LOSS_GAPS];      /* where the newest of them are */
	uint32_t gaps;                  /* there have been so many gaps */
	uint32_t changed;               /* the first number that took this way */
	time_t changed_at;
	time_t settled;                 /* what comes from it since then can answer data that took this way */
	uint32_t told;                  /* the next number, as its newest record said */
	time_t recorded;                /* the last record about this way, or when our data began */
	time_t last;                    /* our last data packet */
	uint32_t since, late;           /* packets since recorded, and those LOSS_LATE seconds after it */
	uint32_t chances, in_chance;    /* LOSS_COUNT_TIME with LOSS_SILENT_PACKETS: each should have led to a record */
	time_t chance;
	bool told_way;                  /* there was a record about this way */
	bool silent;                    /* and it is what loss_pair_silent() said last */
	loss_meter_t to_it;
	loss_mark_t mark[LOSS_MARKS];   /* when we sent which number */
	uint32_t marks;                 /* there have been so many */
	uint32_t rtt[LOSS_RTTS];        /* there on this way, and back on its own one, in ms */
	uint32_t rtts;

	/* Its data to us */
	uint32_t got;
	uint32_t got_told;              /* as we told it last */
	time_t told_at;
	time_t got_at;                  /* the last one */
	uint32_t got_changed;           /* got, LOSS_SETTLE seconds after our data took this way */
	uint32_t slot[LOSS_SLOTS];      /* so many in each 10 seconds */
	time_t slot_at;
	uint32_t busy;                  /* and in the last ones when it told us something */
} loss_pair_t;

/* When data leaves an address family for the other one, and when it comes back */
#define LOSS_LIMIT 5                    /* percent (UDPLossLimit) */
#define LOSS_BETTER 30                  /* the other one must lose at most half, and so many permille less */
#define LOSS_SLOWER 50000               /* and may be slower by a half and this (in microseconds) */
#define LOSS_RATE 5                     /* packets per second: with less there is no hurry, and no fair trial */
#define LOSS_FRESH 60                   /* seconds: an older result says nothing about now */
#define LOSS_ANSWER 7                   /* seconds the other family has to answer at all */
#define LOSS_TRIAL 120                  /* seconds a trial may last: then the traffic for it has ended */
#define LOSS_HOLD 300                   /* seconds without another trial after a change that was kept */
#define LOSS_WAIT 600                   /* seconds before the next trial: doubled by each that follows soon, */
#define LOSS_WAIT_MAX 3600              /* up to this */
#define LOSS_CALM 7200                  /* seconds after which a trial does not follow "soon" */

/* The choice between two families for one node, 0 IPv4 and 1 IPv6 as in loss[] */
typedef struct loss_choice_t {
	uint8_t prefer;                 /* 1 + the family that goes first against the list, 0: as listed */
	uint8_t before;                 /* that before the trial */
	bool trial;
	uint32_t left;                  /* permille that got lost on the way the trial left */
	int left_rtt;                   /* and its round trip time, 0: not known */
	time_t began, ended;            /* this trial, and the last one; 0: there was none */
	time_t hold;                    /* no trial before this */
	time_t again;                   /* when the family listed first gets another trial */
	time_t wait;
} loss_choice_t;

typedef enum loss_step_t {
	LOSS_STAY,                      /* nothing changes */
	LOSS_TRY,                       /* a trial of the other family begins */
	LOSS_KEEP,                      /* it is better */
	LOSS_UNDO,                      /* it is not, or it did not answer */
} loss_step_t;

struct node_t;

extern int loss_limit;

extern void loss_report(loss_meter_t *m, uint32_t sent, uint32_t got);
extern loss_way_t *loss_way(struct node_t *n, int family);
extern void loss_fill_probe(struct node_t *n, int family, uint8_t *probe);
extern void loss_probe_h(struct node_t *n, const sockaddr_t *from, uint8_t *probe, size_t len);
extern void loss_answer_h(struct node_t *n, const sockaddr_t *from, const uint8_t *answer, size_t len);
extern struct node_t *loss_heard_at(struct node_t *likely, const sockaddr_t *from);
extern void loss_received(struct node_t *n, const sockaddr_t *from);
extern uint32_t loss_permille(const loss_meter_t *m);
extern loss_step_t loss_choose(loss_choice_t *c, loss_way_t way[2], int first, int used, const int rtt[2]);
extern void loss_pair_reset(struct node_t *n);
extern void loss_pair_forget(struct node_t *n, const struct node_t *over);
extern void loss_pair_sent(struct node_t *n, const struct node_t *over, int family, uint32_t number);
extern bool loss_pair_received(struct node_t *n);
extern void loss_pair_fill(struct node_t *n, uint8_t *record);
extern void loss_pair_count_h(struct node_t *n, const uint8_t *record, size_t len);
extern int loss_pair_rtt(const struct node_t *n);
extern bool loss_pair_silent(struct node_t *n);
extern bool loss_pair_unanswered(const struct node_t *n);
extern bool loss_pair_silent_start(const struct node_t *n, bool strict);
extern bool loss_pair_answered(const struct node_t *n);
extern void loss_status(struct node_t *n, char *buf, size_t len);

#endif
