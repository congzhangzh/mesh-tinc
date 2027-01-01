/*
    address_cache.c -- Manage cache of recently seen addresses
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

#include "system.h"

#include "address_cache.h"
#include "conf.h"
#include "connection.h"
#include "edge.h"
#include "lookup.h"
#include "names.h"
#include "netutl.h"
#include "xalloc.h"

static const unsigned int NOT_CACHED = UINT_MAX;

/* How long a name that was just asked can hold up its own last answer and the addresses below it.
   All names are asked at the same time, so this is also the longest pause in a round, whatever the
   number of names. */
static const struct timeval NAME_PAUSE = {0, 300000};

// Find edges pointing to this node, and use them to build a list of unique, known addresses.
static struct addrinfo *get_known_addresses(node_t *n) {
	struct addrinfo *ai = NULL;
	struct addrinfo *oai = NULL;

	for splay_each(edge_t, e, &n->edge_tree) {
		if(!e->reverse) {
			continue;
		}

		bool found = false;

		for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
			if(!sockaddrcmp(&e->reverse->address, (sockaddr_t *)aip->ai_addr)) {
				found = true;
				break;
			}
		}

		if(found) {
			continue;
		}

		oai = ai;
		ai = xzalloc(sizeof(*ai));
		ai->ai_family = e->reverse->address.sa.sa_family;
		ai->ai_socktype = SOCK_STREAM;
		ai->ai_protocol = IPPROTO_TCP;
		ai->ai_addrlen = SALEN(e->reverse->address.sa);
		ai->ai_addr = xmalloc(ai->ai_addrlen);
		memcpy(ai->ai_addr, &e->reverse->address, ai->ai_addrlen);
		ai->ai_next = oai;
	}

	return ai;
}

static unsigned int find_cached(address_cache_t *cache, const sockaddr_t *sa) {
	for(unsigned int i = 0; i < cache->data.used; i++)
		if(!sockaddrcmp(&cache->data.address[i], sa)) {
			return i;
		}

	return NOT_CACHED;
}

void add_recent_address(address_cache_t *cache, const sockaddr_t *sa) {
	// Check if it's already cached
	unsigned int pos = find_cached(cache, sa);

	// It's in the first spot, so nothing to do
	if(pos == 0) {
		return;
	}

	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Caching recent address for %s", cache->node->name);

	// Shift everything, move/add the address to the first slot
	if(pos == NOT_CACHED) {
		if(cache->data.used < MAX_CACHED_ADDRESSES) {
			cache->data.used++;
		}

		pos = cache->data.used - 1;
	}

	memmove(&cache->data.address[1], &cache->data.address[0], pos * sizeof(cache->data.address[0]));

	cache->data.address[0] = *sa;

	// Write the cache
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, cache->node->name);
	FILE *fp = fopen(fname, "wb");

	if(fp) {
		fwrite(&cache->data, sizeof(cache->data), 1, fp);
		fclose(fp);
	}
}

/* Remember where to dial the node of this connection. An outgoing can be carried by a connection
   the peer dialled (both ends have a ConnectTo): the port of that address is the random one the
   peer dialled from, nobody listens there. Its edge has the port the peer listens on.
   A hole punch is another matter: the port it came from is the one the peer's NAT opened. */
void add_connection_address(address_cache_t *cache, const connection_t *c) {
	bool peer_dialled = !c->status.dialled && !c->status.punch;

	add_recent_address(cache, peer_dialled && c->edge ? &c->edge->address : &c->address);
}

/* An Address line: a name or a number, and perhaps a port. The default is that of the Port line. */
static void parse_address_line(splay_tree_t *config_tree, const config_t *cfg, char **address, char **port) {
	get_config_string(cfg, address);

	char *space = strchr(*address, ' ');

	if(space) {
		*port = xstrdup(space + 1);
		*space = 0;
	} else if(!get_config_string(lookup_config(config_tree, "Port"), port)) {
		*port = xstrdup("655");
	}
}

typedef bool (*address_line_cb_t)(const char *address, const char *port, void *data);

/* Call cb for each Address line, until it returns true. Returns the last result. */
static bool for_address_lines(splay_tree_t *config_tree, address_line_cb_t cb, void *data) {
	bool result = false;

	for(config_t *cfg = lookup_config(config_tree, "Address"); cfg && !result; cfg = lookup_config_next(config_tree, cfg)) {
		char *address, *port;
		parse_address_line(config_tree, cfg, &address, &port);
		result = cb(address, port, data);
		free(address);
		free(port);
	}

	return result;
}

static bool for_node_address_lines(const node_t *node, address_line_cb_t cb, void *data) {
	splay_tree_t config_tree;
	init_configuration(&config_tree);
	read_host_config(&config_tree, node->name, false);
	bool result = for_address_lines(&config_tree, cb, data);
	splay_empty_tree(&config_tree);
	return result;
}

static bool ask_line(const char *address, const char *port, void *data) {
	(void)data;
	lookup_ask(address, port, SOCK_STREAM);
	return false;
}

static bool open_line(const char *address, const char *port, void *data) {
	struct timeval asked;
	struct timeval *last = data;

	if(lookup_is_open(address, port, SOCK_STREAM, &asked) && timercmp(&asked, last, >)) {
		*last = asked;
	}

	return false;
}

bool node_names_open(const node_t *node, struct timeval *asked) {
	timerclear(asked);
	for_node_address_lines(node, open_line, asked);
	return timerisset(asked);
}

typedef struct line_t {
	const char *address;
	const char *port;
} line_t;

static bool same_line(const char *address, const char *port, void *data) {
	const line_t *line = data;
	return !strcmp(address, line->address) && !strcmp(port, line->port);
}

bool node_has_address_line(const node_t *node, const char *address, const char *port) {
	line_t line = {address, port};
	return for_node_address_lines(node, same_line, &line);
}

/* Should we wait for the answer to this name, before we go on with what we know? */
static bool pause_for(address_cache_t *cache, const char *address, const char *port) {
	struct timeval asked;

	if(!cache->may_pause || !lookup_is_open(address, port, SOCK_STREAM, &asked)) {
		return false;
	}

	timeradd(&asked, &NAME_PAUSE, &cache->pause_end);
	return timercmp(&now, &cache->pause_end, <) && !timercmp(&now, &asked, <);
}

static struct addrinfo *reverse(struct addrinfo *ai) {
	struct addrinfo *reversed = NULL;

	while(ai) {
		struct addrinfo *next = ai->ai_next;
		ai->ai_next = reversed;
		reversed = ai;
		ai = next;
	}

	return reversed;
}

const sockaddr_t *get_recent_address(address_cache_t *cache) {
	if(cache->done) {
		return NULL;
	}

	// With TCPPull = no, neither the cache nor other nodes' edges: only the Address lines
	if(!node_knob(cache->node, KNOB_TCP_PULL)) {
		goto config;
	}

	// Check if there is an address in our cache of recently seen addresses
	if(cache->tried < cache->data.used) {
		return &cache->data.address[cache->tried++];
	}

	// Next, check any recently seen addresses not in our cache
	while(cache->tried == cache->data.used) {
		if(!cache->ai) {
			cache->aip = cache->ai = get_known_addresses(cache->node);
		}

		if(cache->ai) {
			if(cache->aip) {
				sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;
				cache->aip = cache->aip->ai_next;

				if(find_cached(cache, sa) != NOT_CACHED) {
					continue;
				}

				return sa;
			} else {
				lookup_free(cache->ai);
				cache->ai = NULL;
			}
		}

		cache->tried++;
	}

config:

	// Otherwise, check if there are any known Address statements
	if(!cache->config_tree) {
		cache->config_tree = create_configuration();
		read_host_config(cache->config_tree, cache->node->name, false);
		cache->cfg = lookup_config(cache->config_tree, "Address");

		if(!cache->dont_ask) {
			for_address_lines(cache->config_tree, ask_line, NULL);
		}
	}

	while(cache->cfg && !cache->aip) {
		char *address, *port;
		parse_address_line(cache->config_tree, cache->cfg, &address, &port);

		if(cache->ai) {
			lookup_free(cache->ai);
		}

		/* tinc has always tried the addresses of a name from the last to the first */
		cache->aip = cache->ai = reverse(lookup_name(address, port, SOCK_STREAM, false));

		if(lookup_is_open(address, port, SOCK_STREAM, NULL)) {
			cache->name_open = true;
		}

		bool pause = pause_for(cache, address, port);
		free(address);
		free(port);

		if(pause) {
			/* Come back to this line: its last answer may be out of date */
			lookup_free(cache->ai);
			cache->aip = cache->ai = NULL;
			return NULL;
		}

		cache->cfg = lookup_config_next(cache->config_tree, cache->cfg);
	}

	if(cache->ai) {
		if(cache->aip) {
			sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;

			cache->aip = cache->aip->ai_next;
			return sa;
		} else {
			lookup_free(cache->ai);
			cache->ai = NULL;
		}
	}

	// We're all out of addresses.
	exit_configuration(cache->config_tree);
	cache->config_tree = NULL;
	cache->done = true;

	return NULL;
}

address_cache_t *open_address_cache(node_t *node) {
	address_cache_t *cache = xmalloc(sizeof(*cache));
	cache->node = node;

	// Try to open an existing address cache
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, node->name);
	FILE *fp = fopen(fname, "rb");

	if(!fp || fread(&cache->data, sizeof(cache->data), 1, fp) != 1 || cache->data.version != ADDRESS_CACHE_VERSION) {
		memset(&cache->data, 0, sizeof(cache->data));
	}

	if(fp) {
		fclose(fp);
	}

	// Ensure we have a valid state
	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	cache->tried = 0;
	cache->done = false;
	cache->dont_ask = false;
	cache->name_open = false;
	cache->may_pause = false;
	cache->data.version = ADDRESS_CACHE_VERSION;

	if(cache->data.used > MAX_CACHED_ADDRESSES) {
		cache->data.used = 0;
	}

	return cache;
}

void reset_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		lookup_free(cache->ai);
	}

	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	cache->tried = 0;
	cache->done = false;
	cache->dont_ask = false;
	cache->name_open = false;
}

void close_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		lookup_free(cache->ai);
	}

	free(cache);
}
