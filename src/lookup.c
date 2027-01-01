/*
    lookup.c -- look up names without stopping the main loop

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
   getaddrinfo() waits for the name server: 5 to 10 seconds, or more, if that does not answer. In
   the main loop that would stop all of tincd for as long, its healthy connections too. So a helper
   thread calls it, and nothing else:

   - The main loop puts a question in a queue, and goes on with what it knows: the addresses of the
     last good answer, which are kept here for as long as tincd runs.
   - The helper thread takes one question at a time, and puts it in a second queue with its answer.
     Then it wakes the main loop, with a pipe or (on Windows) an event.
   - The main loop takes the answer and calls name_answered(), which looks for those that can use it.

   The two sides share only what is in "shared" below. A question is a copy, with a number: nothing
   in it points to a node or a connection, because those may be gone when the answer comes.
*/

#include "system.h"

#ifndef HAVE_WINDOWS
#include <pthread.h>
#endif

#include "event.h"
#include "list.h"
#include "logger.h"
#include "lookup.h"
#include "net.h"
#include "utils.h"
#include "xalloc.h"

/* The C libraries need much less (under 20 KB), but a system can add its own modules for looking
   up names. This is what macOS gives to a thread; musl's default is 128 KB. */
#define LOOKUP_STACK_SIZE (512 * 1024)

/* No question waits longer than this (in seconds) behind more urgent ones that came later */
#define LOOKUP_PATIENCE 30

/* Which question goes first */
typedef enum urgency_t {
	NEVER_ASKED,                    /* nothing is known about this name */
	NEVER_ANSWERED,                 /* it was asked before, but there never was an answer */
	ASKED_AGAIN,                    /* we have an address: is it still the right one? */
} urgency_t;

typedef struct question_t {
	struct question_t *next;
	unsigned int number;
	urgency_t urgency;
	time_t asked;
	char *address;
	char *service;
	struct addrinfo hint;

	/* The answer */
	struct addrinfo *ai;
	int err;
	int system_errno;
} question_t;

typedef struct queue_t {
	question_t *head;
	question_t *tail;
} queue_t;

/* What the two threads share. Touch it only between lock() and unlock(). */
static struct {
	queue_t questions;
	queue_t answers;
	bool stopped;                   /* tincd is exiting: nobody waits for an answer any more */
} shared;

/* A name in the memory of the main loop */
typedef struct name_t {
	char *address;
	char *service;
	int socktype;
	int family;
	struct addrinfo *ai;            /* the last good answer */
	bool answered;                  /* good or not */
	unsigned int question;          /* the number of the open question, 0 if there is none */
	struct timeval asked;           /* when that one was asked */
} name_t;

static void free_name(name_t *name) {
	free(name->address);
	free(name->service);
	lookup_free(name->ai);
	free(name);
}

/* As many as there are different names in the configuration files since tincd started: a short list */
static list_t names = {.delete = (list_action_t)free_name};

static void push(queue_t *queue, question_t *q) {
	q->next = NULL;

	if(queue->tail) {
		queue->tail->next = q;
	} else {
		queue->head = q;
	}

	queue->tail = q;
}

static void unlink_question(queue_t *queue, question_t *q) {
	question_t *prev = NULL;

	for(question_t *i = queue->head; i != q; i = i->next) {
		prev = i;
	}

	if(prev) {
		prev->next = q->next;
	} else {
		queue->head = q->next;
	}

	if(queue->tail == q) {
		queue->tail = prev;
	}

	q->next = NULL;
}

static void free_question(question_t *q) {
	if(q->ai) {
		freeaddrinfo(q->ai);
	}

	free(q->address);
	free(q->service);
	free(q);
}

static void free_queue(queue_t *queue) {
	while(queue->head) {
		question_t *q = queue->head;
		unlink_question(queue, q);
		free_question(q);
	}
}

/* The most urgent question, the oldest of these; but first one that waited for too long */
static question_t *next_question(queue_t *queue) {
	question_t *best = queue->head;

	if(!best || time(NULL) - best->asked > LOOKUP_PATIENCE) {
		return best;
	}

	for(question_t *q = best->next; q; q = q->next) {
		if(q->urgency < best->urgency) {
			best = q;
		}
	}

	return best;
}

/* Runs in the helper thread: no logger, and nothing else that belongs to the main loop */
static void answer(question_t *q) {
#if HAVE_DECL_RES_INIT
	/* The name servers may have changed since the last question. On some systems each thread has its
	   own copy of these settings, so this must be done in the thread that asks. */
	res_init();
#endif
	q->err = getaddrinfo(q->address, q->service, &q->hint, &q->ai);
	q->system_errno = errno;

	if(q->err) {
		q->ai = NULL;
	}
}

/* ---- The helper thread, and how the two threads wait for each other ---- */

static io_t answer_io;

static void answer_io_handler(void *data, int flags);

#ifdef HAVE_WINDOWS

static CRITICAL_SECTION mutex;
static HANDLE question_event;
static WSAEVENT answer_event;

static void lock(void) {
	EnterCriticalSection(&mutex);
}

static void unlock(void) {
	LeaveCriticalSection(&mutex);
}

static void wake_helper(void) {
	SetEvent(question_event);
}

/* Called and returns with the lock held */
static void wait_for_question(void) {
	unlock();
	WaitForSingleObject(question_event, INFINITE);
	lock();
}

static void wake_main_loop(void) {
	WSASetEvent(answer_event);
}

static void main_loop_awake(void) {
	WSAResetEvent(answer_event);
}

#else

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t question_cond = PTHREAD_COND_INITIALIZER;
static int answer_pipe[2] = {-1, -1};

static void lock(void) {
	pthread_mutex_lock(&mutex);
}

static void unlock(void) {
	pthread_mutex_unlock(&mutex);
}

static void wake_helper(void) {
	pthread_cond_signal(&question_cond);
}

/* Called and returns with the lock held */
static void wait_for_question(void) {
	pthread_cond_wait(&question_cond, &mutex);
}

static void wake_main_loop(void) {
	if(write(answer_pipe[1], "", 1) != 1) {
		// The pipe is full, so the main loop will wake up anyway.
	}
}

static void main_loop_awake(void) {
	char buf[64];

	while(read(answer_pipe[0], buf, sizeof(buf)) == sizeof(buf)) {
	}
}

#endif

static void helper(void) {
	lock();

	while(!shared.stopped) {
		question_t *q = next_question(&shared.questions);

		if(!q) {
			wait_for_question();
			continue;
		}

		unlink_question(&shared.questions, q);
		unlock();

		answer(q);

		lock();

		if(shared.stopped) {
			free_question(q);
		} else {
			push(&shared.answers, q);
			wake_main_loop();
		}
	}

	unlock();
}

#ifdef HAVE_WINDOWS

static unsigned int __stdcall helper_thread(void *data) {
	(void)data;
	helper();
	return 0;
}

static bool start_helper(void) {
	InitializeCriticalSection(&mutex);
	question_event = CreateEvent(NULL, FALSE, FALSE, NULL);
	answer_event = WSACreateEvent();

	if(!question_event || answer_event == WSA_INVALID_EVENT) {
		return false;
	}

	HANDLE thread = (HANDLE)_beginthreadex(NULL, LOOKUP_STACK_SIZE, helper_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);

	if(!thread) {
		return false;
	}

	CloseHandle(thread);
	io_add_event(&answer_io, answer_io_handler, NULL, answer_event);
	return true;
}

#else

static void *helper_thread(void *data) {
	(void)data;
	helper();
	return NULL;
}

static bool start_helper(void) {
	if(pipe(answer_pipe)) {
		return false;
	}

	for(int i = 0; i < 2; i++) {
		fcntl(answer_pipe[i], F_SETFL, fcntl(answer_pipe[i], F_GETFL) | O_NONBLOCK);
#ifdef FD_CLOEXEC
		fcntl(answer_pipe[i], F_SETFD, FD_CLOEXEC);
#endif
	}

	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&attr, LOOKUP_STACK_SIZE);

	/* A new thread starts with the signals that are blocked now. Signals are for the main loop:
	   in the helper they would only disturb a lookup. */
	sigset_t all, old;
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);

	pthread_t thread;
	int err = pthread_create(&thread, &attr, helper_thread, NULL);

	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);

	if(err) {
		close(answer_pipe[0]);
		close(answer_pipe[1]);
		errno = err;
		return false;
	}

	io_add(&answer_io, answer_io_handler, NULL, answer_pipe[0], IO_READ);
	return true;
}

#endif

static enum {
	HELPER_NOT_STARTED,
	HELPER_RUNS,
	HELPER_FAILED,
	HELPER_STOPPED,
} helper_state;

/* The thread starts with the first question, because tincd may call fork() before that to go to
   the background: a thread does not survive that. */
static bool helper_runs(void) {
	if(helper_state == HELPER_NOT_STARTED) {
		if(start_helper()) {
			helper_state = HELPER_RUNS;
		} else {
			helper_state = HELPER_FAILED;
#ifdef HAVE_WINDOWS
			const char *reason = winerror(GetLastError());
#else
			const char *reason = strerror(errno);
#endif
			logger(DEBUG_ALWAYS, LOG_WARNING, "Could not start a thread for looking up names, tincd stops for each lookup: %s", reason);
		}
	} else if(helper_state == HELPER_STOPPED) {
		/* tincd was started a second time in the same process. The first thread may still be there. */
		helper_state = HELPER_FAILED;
		logger(DEBUG_ALWAYS, LOG_WARNING, "No thread for looking up names after a second start, tincd stops for each lookup");
	}

	return helper_state == HELPER_RUNS;
}

/* ---- The memory of names: the main loop only ---- */

void lookup_free(struct addrinfo *ai) {
	while(ai) {
		struct addrinfo *next = ai->ai_next;
		free(ai->ai_addr);
		free(ai);
		ai = next;
	}
}

static struct addrinfo *copy_addresses(const struct addrinfo *ai) {
	struct addrinfo *first = NULL;
	struct addrinfo **end = &first;

	for(; ai; ai = ai->ai_next) {
		struct addrinfo *copy = xzalloc(sizeof(*copy));
		copy->ai_family = ai->ai_family;
		copy->ai_socktype = ai->ai_socktype;
		copy->ai_protocol = ai->ai_protocol;
		copy->ai_addrlen = ai->ai_addrlen;
		copy->ai_addr = xmalloc(ai->ai_addrlen);
		memcpy(copy->ai_addr, ai->ai_addr, ai->ai_addrlen);
		*end = copy;
		end = &copy->ai_next;
	}

	return first;
}

static name_t *find_name(const char *address, const char *service, int socktype) {
	for list_each(name_t, name, &names) {
		if(name->socktype == socktype && name->family == addressfamily && !strcmp(name->address, address) && !strcmp(name->service, service)) {
			return name;
		}
	}

	return NULL;
}

static name_t *get_name_entry(const char *address, const char *service, int socktype) {
	name_t *name = find_name(address, service, socktype);

	if(!name) {
		name = xzalloc(sizeof(*name));
		name->address = xstrdup(address);
		name->service = xstrdup(service);
		name->socktype = socktype;
		name->family = addressfamily;
		list_insert_tail(&names, name);
	}

	return name;
}

static question_t *new_question(const char *address, const char *service, int socktype) {
	question_t *q = xzalloc(sizeof(*q));
	q->address = xstrdup(address);
	q->service = xstrdup(service);
	q->hint.ai_family = addressfamily;
	q->hint.ai_socktype = socktype;
	return q;
}

static void log_error(const question_t *q) {
	if(q->err) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Error looking up %s port %s: %s", q->address, q->service, q->err == EAI_SYSTEM ? strerror(q->system_errno) : gai_strerror(q->err));
	}
}

/* A failed lookup does not make us forget the last good answer: a name server that is away says
   nothing about the address. */
static void remember(name_t *name, const question_t *q) {
	log_error(q);
	name->answered = true;

	if(q->ai) {
		lookup_free(name->ai);
		name->ai = copy_addresses(q->ai);
	}
}

static void ask_and_wait(name_t *name) {
	question_t *q = new_question(name->address, name->service, name->socktype);
	answer(q);
	remember(name, q);
	free_question(q);
}

static void ask(name_t *name) {
	if(name->question) {
		return;                 /* once is enough */
	}

	if(!helper_runs()) {
		ask_and_wait(name);
		return;
	}

	static unsigned int last_number = 0;

	if(!++last_number) {
		++last_number;
	}

	/* The time at which the event loop woke up may be some time ago, when tincd starts for example */
	gettimeofday(&now, NULL);
	name->question = last_number;
	name->asked = now;

	question_t *q = new_question(name->address, name->service, name->socktype);
	q->number = last_number;
	q->asked = now.tv_sec;
	q->urgency = name->ai ? ASKED_AGAIN : name->answered ? NEVER_ANSWERED : NEVER_ASKED;

	lock();
	push(&shared.questions, q);
	wake_helper();
	unlock();
}

static bool is_number(const char *address) {
	struct addrinfo *ai = NULL;
	struct addrinfo hint = {
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_NUMERICHOST,
	};

	if(getaddrinfo(address, NULL, &hint, &ai)) {
		return false;
	}

	freeaddrinfo(ai);
	return true;
}

/* A number needs no name server: the answer is there at once, and nothing is remembered */
static struct addrinfo *lookup_number(const char *address, const char *service, int socktype) {
	question_t *q = new_question(address, service, socktype);
	q->hint.ai_flags = AI_NUMERICHOST;
	q->err = getaddrinfo(address, service, &q->hint, &q->ai);
	q->system_errno = errno;

	if(q->err) {
		q->ai = NULL;
	}

	log_error(q);
	struct addrinfo *ai = copy_addresses(q->ai);
	free_question(q);
	return ai;
}

void lookup_ask(const char *address, const char *service, int socktype) {
	if(!is_number(address)) {
		ask(get_name_entry(address, service, socktype));
	}
}

struct addrinfo *lookup_name(const char *address, const char *service, int socktype, bool again) {
	if(is_number(address)) {
		return lookup_number(address, service, socktype);
	}

	name_t *name = get_name_entry(address, service, socktype);

	if(again || !name->answered) {
		ask(name);
	}

	return copy_addresses(name->ai);
}

struct addrinfo *lookup_name_wait(const char *address, const char *service, int socktype) {
	if(is_number(address)) {
		return lookup_number(address, service, socktype);
	}

	name_t *name = get_name_entry(address, service, socktype);
	ask_and_wait(name);
	return copy_addresses(name->ai);
}

bool lookup_is_open(const char *address, const char *service, int socktype, struct timeval *asked) {
	const name_t *name = find_name(address, service, socktype);

	if(!name || !name->question) {
		return false;
	}

	if(asked) {
		*asked = name->asked;
	}

	return true;
}

static void take_answer(const question_t *q) {
	for list_each(name_t, name, &names) {
		if(name->question != q->number) {
			continue;
		}

		struct timeval took;

		gettimeofday(&now, NULL);
		timersub(&now, &name->asked, &took);

		if(q->ai) {
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Looked up %s port %s in %ld.%03ld s", q->address, q->service, (long)took.tv_sec, (long)took.tv_usec / 1000);
		}

		bool first = !name->ai && q->ai;
		name->question = 0;
		remember(name, q);

		/* An answer for the address family we used before a reload: only remembered */
		if(name->family == addressfamily) {
			name_answered(name->address, name->service, name->socktype, q->ai, first);
		}

		return;
	}
}

void lookup_read_answers(void) {
	if(helper_state != HELPER_RUNS) {
		return;
	}

	while(true) {
		lock();
		question_t *q = shared.answers.head;

		if(q) {
			unlink_question(&shared.answers, q);
		}

		unlock();

		if(!q) {
			return;
		}

		take_answer(q);
		free_question(q);
	}
}

static void answer_io_handler(void *data, int flags) {
	(void)data;
	(void)flags;

	/* In this order: an answer that comes in between wakes us again */
	main_loop_awake();
	lookup_read_answers();
}

/* The helper may be waiting for a name server: that cannot be cut short, and tincd does not wait
   for it. If its answer comes while the process still lives, the helper finds shared.stopped set,
   drops the answer and ends: from here on it touches nothing but "shared" and its lock, which
   are never freed. */
void lookup_exit(void) {
	if(helper_state == HELPER_RUNS) {
		lock();
		shared.stopped = true;
		free_queue(&shared.questions);
		free_queue(&shared.answers);
		wake_helper();
		unlock();

		io_del(&answer_io);
#ifndef HAVE_WINDOWS
		close(answer_pipe[0]);
		close(answer_pipe[1]);
#endif
		helper_state = HELPER_STOPPED;
	}

	list_empty_list(&names);
}
