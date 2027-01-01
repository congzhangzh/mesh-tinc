#ifndef TINC_ADDRESS_CACHE_H
#define TINC_ADDRESS_CACHE_H

/*
    address_cache.h -- header for address_cache.c
    Copyright (C) 2018 Guus Sliepen <guus@tinc-vpn.org>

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

#define MAX_CACHED_ADDRESSES 8
#define ADDRESS_CACHE_VERSION 1

typedef struct address_cache_t {
	struct node_t *node;
	struct splay_tree_t *config_tree;
	struct config_t *cfg;
	struct addrinfo *ai;
	struct addrinfo *aip;
	unsigned int tried;
	bool done;                      /* every address was returned; reset_address_cache() starts again */
	bool dont_ask;                  /* use what is known of the names, do not ask them again */
	bool name_open;                 /* a name we came across is asked and not answered yet */
	bool may_pause;                 /* get_recent_address() may return NULL before done, see there */
	struct timeval pause_end;

	struct {
		unsigned int version;
		unsigned int used;
		sockaddr_t address[MAX_CACHED_ADDRESSES];
	} data;
} address_cache_t;

void add_recent_address(address_cache_t *cache, const sockaddr_t *sa);
void add_connection_address(address_cache_t *cache, const struct connection_t *c);

/* The next address, NULL after the last one. Never waits: a name that was not answered yet gives its
   last good answer, or is passed over. With may_pause it first gets a short moment, so that a new
   address is dialled and not the old one, and a name above a number in the hosts file before that
   number: then this returns NULL although cache->done is not set. Call it again when there is an
   answer, or at cache->pause_end. */
const sockaddr_t *get_recent_address(address_cache_t *cache);

/* Is a name in an Address line of this node asked and not answered yet? *asked: when the last of them was */
bool node_names_open(const struct node_t *node, struct timeval *asked);

/* Does an Address line of this node say this, as its hosts file is now? */
bool node_has_address_line(const struct node_t *node, const char *address, const char *port);

void close_address_cache(address_cache_t *cache);
address_cache_t *open_address_cache(node_t *node) ATTR_DEALLOCATOR(close_address_cache);
void reset_address_cache(address_cache_t *cache);

#endif
