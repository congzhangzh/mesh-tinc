#ifndef TINC_LOOKUP_H
#define TINC_LOOKUP_H

/*
    lookup.h -- header for lookup.c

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

#include "system.h"

/* All of these are for the main loop only. The lists of addresses they return belong to the caller. */

extern void lookup_free(struct addrinfo *ai);

/* The addresses of a name (or a number) as far as they are known now, NULL if none is. Never waits.
   With ask, the name is asked again; a name that was never asked is asked in any case. */
extern struct addrinfo *lookup_name(const char *address, const char *service, int socktype, bool ask) ATTR_DEALLOCATOR(lookup_free);

/* Ask for a name now and use the answer later; nothing to do for a number */
extern void lookup_ask(const char *address, const char *service, int socktype);

/* The same as lookup_name(), but waits for the answer: only for the start of tincd, before its main loop runs */
extern struct addrinfo *lookup_name_wait(const char *address, const char *service, int socktype) ATTR_DEALLOCATOR(lookup_free);

/* Is this name asked and not answered yet? If so, *asked is when that was (asked may be NULL). */
extern bool lookup_is_open(const char *address, const char *service, int socktype, struct timeval *asked);

/* Take the answers that are there. The main loop does that by itself; call this only after
   something that may have kept the main loop from it. */
extern void lookup_read_answers(void);

extern void lookup_exit(void);

/* In net_socket.c: called for each answer. ai is NULL if the name could not be looked up;
   first: it is the first time that addresses of this name are known. */
extern void name_answered(const char *address, const char *service, int socktype, const struct addrinfo *ai, bool first);

#endif
