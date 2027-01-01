/*
    conf.c -- configuration code
    Copyright (C) 1998      Robert van der Meulen
                  1998-2005 Ivo Timmermans
                  2000      Cris van Pelt
                  2010-2011 Julien Muchembled <jm@jmuchemb.eu>
                  2000-2022 Guus Sliepen <guus@tinc-vpn.org>
                  2013      Florent Clairambault <florent@clairambault.fr>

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

#include "splay_tree.h"
#include "connection.h"
#include "conf.h"
#include "list.h"
#include "logger.h"
#include "names.h"
#include "netutl.h"             /* for str2address */
#include "protocol.h"
#include "xalloc.h"

int pinginterval = 0;           /* seconds between pings */
int pingtimeout = 0;            /* seconds to wait for response */

/* global/host configuration values given at the command line */
list_t cmdline_conf = {
	.head = NULL,
	.tail = NULL,
	.count = 0,
	.delete = (list_action_t)free_config,
};

static int config_compare(const config_t *a, const config_t *b) {
	int result;

	result = strcasecmp(a->variable, b->variable);

	if(result) {
		return result;
	}

	/* give priority to command line options */
	result = !b->file - !a->file;

	if(result) {
		return result;
	}

	result = a->line - b->line;

	if(result) {
		return result;
	} else {
		return a->file ? strcmp(a->file, b->file) : 0;
	}
}

splay_tree_t config_tree = {
	.compare = (splay_compare_t) config_compare,
	.delete = (splay_action_t) free_config,
};

splay_tree_t *create_configuration(void) {
	splay_tree_t *tree = splay_alloc_tree(NULL, NULL);
	init_configuration(tree);
	return tree;
}

void init_configuration(splay_tree_t *tree) {
	memset(tree, 0, sizeof(*tree));
	tree->compare = (splay_compare_t) config_compare;
	tree->delete = (splay_action_t) free_config;
}

void exit_configuration(splay_tree_t *config_tree) {
	splay_delete_tree(config_tree);
}

config_t *new_config(void) {
	return xzalloc(sizeof(config_t));
}

void free_config(config_t *cfg) {
	free(cfg->variable);
	free_string(cfg->value);
	free(cfg->file);
	free(cfg);
}

void config_add(splay_tree_t *config_tree, config_t *cfg) {
	splay_insert(config_tree, cfg);
}

config_t *lookup_config(splay_tree_t *config_tree, const char *variable) {
	const config_t cfg = {
		.variable = (char *)variable,
		.file = NULL,
		.line = 0,
	};

	config_t *found = splay_search_closest_greater(config_tree, &cfg);

	if(!found) {
		return NULL;
	}

	if(strcasecmp(found->variable, variable)) {
		return NULL;
	}

	return found;
}

config_t *lookup_config_next(splay_tree_t *config_tree, const config_t *cfg) {
	splay_node_t *node;
	config_t *found;

	node = splay_search_node(config_tree, cfg);

	if(node) {
		if(node->next) {
			found = node->next->data;

			if(!strcasecmp(found->variable, cfg->variable)) {
				return found;
			}
		}
	}

	return NULL;
}

/* Whether file is in the directory dir, given as SLASH "name" SLASH. The one it is in, not one further up: a network
   can have any name. */
static bool file_in(const char *file, const char *dir) {
	const char *last = strrchr(file, *SLASH);
	const size_t len = strlen(dir);

	return last && (size_t)(last + 1 - file) >= len && !strncmp(last + 1 - len, dir, len);
}

/* Where a config line comes from: -1 hosts/<myself>, 1 tinc.conf, 2 conf.d, 3 the command line */
static int config_rank(const config_t *cfg) {
	if(!cfg->file) {
		return 3;
	}

	if(file_in(cfg->file, SLASH "hosts" SLASH)) {
		return -1;
	}

	return file_in(cfg->file, SLASH "conf.d" SLASH) ? 2 : 1;
}

/* a wins over b: a higher rank, or the same rank and later (file name order, then line) */
static bool config_wins(const config_t *a, int ra, const config_t *b, int rb) {
	if(ra != rb) {
		return ra > rb;
	}

	int c = (a->file && b->file) ? strcmp(a->file, b->file) : 0;
	return c > 0 || (c == 0 && a->line > b->line);
}

const char *config_where(const config_t *cfg) {
	return cfg->file ? cfg->file : "the command line";
}

/* The line that counts of a variable that holds for this node as a whole: the command line wins over conf.d, conf.d
   over tinc.conf, and the later line over the earlier one. (lookup_config() gives the lowest line number, whatever
   the file.) One in this node's own host file does not count: in_host_file is what the log says about it. */
const config_t *lookup_config_node_wide(const char *variable, const char *in_host_file) {
	const config_t *chosen = NULL;
	int chosen_rank = 0;

	for(const config_t *cfg = lookup_config(&config_tree, variable); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		int rank = config_rank(cfg);

		if(rank < 0) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "%s in %s line %d %s", variable, config_where(cfg), cfg->line, in_host_file);
			continue;
		}

		if(!chosen || config_wins(cfg, rank, chosen, chosen_rank)) {
			chosen = cfg;
			chosen_rank = rank;
		}
	}

	if(!chosen) {
		return NULL;
	}

	for(const config_t *cfg = lookup_config(&config_tree, variable); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		const int rank = config_rank(cfg);

		if(cfg != chosen && rank >= 0) {
			/* A default in tinc.conf and the choice in conf.d is normal use */
			const int level = chosen_rank == 2 && rank == 1 ? LOG_INFO : LOG_WARNING;
			logger(DEBUG_ALWAYS, level, "%s is given more than once: using %s line %d, ignoring %s line %d", variable, config_where(chosen), chosen->line, config_where(cfg), cfg->line);
		}
	}

	return chosen;
}

bool get_config_bool(const config_t *cfg, bool *result) {
	if(!cfg) {
		return false;
	}

	if(!strcasecmp(cfg->value, "yes")) {
		*result = true;
		return true;
	} else if(!strcasecmp(cfg->value, "no")) {
		*result = false;
		return true;
	}

	logger(DEBUG_ALWAYS, LOG_ERR, "\"yes\" or \"no\" expected for configuration variable %s in %s line %d",
	       cfg->variable, cfg->file, cfg->line);

	return false;
}

bool get_config_int(const config_t *cfg, int *result) {
	if(!cfg) {
		return false;
	}

	if(sscanf(cfg->value, "%d", result) == 1) {
		return true;
	}

	logger(DEBUG_ALWAYS, LOG_ERR, "Integer expected for configuration variable %s in %s line %d",
	       cfg->variable, cfg->file, cfg->line);

	return false;
}

bool get_config_string(const config_t *cfg, char **result) {
	if(!cfg) {
		return false;
	}

	*result = xstrdup(cfg->value);

	return true;
}

bool get_config_address(const config_t *cfg, struct addrinfo **result) {
	struct addrinfo *ai;

	if(!cfg) {
		return false;
	}

	ai = str2addrinfo(cfg->value, NULL, 0);

	if(ai) {
		*result = ai;
		return true;
	}

	logger(DEBUG_ALWAYS, LOG_ERR, "Hostname or IP address expected for configuration variable %s in %s line %d",
	       cfg->variable, cfg->file, cfg->line);

	return false;
}

/*
  Read exactly one line and strip the trailing newline if any.
*/
static char *readline(FILE *fp, char *buf, size_t buflen) {
	char *newline = NULL;
	char *p;

	if(feof(fp)) {
		return NULL;
	}

	p = fgets(buf, (int) buflen, fp);

	if(!p) {
		return NULL;
	}

	newline = strchr(p, '\n');

	if(!newline) {
		return buf;
	}

	/* kill newline and carriage return if necessary */
	*newline = '\0';

	if(newline > p && newline[-1] == '\r') {
		newline[-1] = '\0';
	}

	return buf;
}

config_t *parse_config_line(char *line, const char *fname, int lineno) {
	config_t *cfg;
	char *variable, *value, *eol;
	variable = value = line;

	eol = line + strlen(line);

	while(eol > line && strchr("\t ", eol[-1])) {
		--eol;
		*eol = '\0';
	}

	size_t len = strcspn(value, "\t =");
	value += len;
	value += strspn(value, "\t ");

	// NOLINTNEXTLINE
	if(*value == '=') {
		value++;
		value += strspn(value, "\t ");
	}

	variable[len] = '\0';

	if(!*value) {
		const char err[] = "No value for variable";

		if(fname)
			logger(DEBUG_ALWAYS, LOG_ERR, "%s `%s' on line %d while reading config file %s",
			       err, variable, lineno, fname);
		else
			logger(DEBUG_ALWAYS, LOG_ERR, "%s `%s' in command line option %d",
			       err, variable, lineno);

		return NULL;
	}

	cfg = new_config();
	cfg->variable = xstrdup(variable);
	cfg->value = xstrdup(value);
	cfg->file = fname ? xstrdup(fname) : NULL;
	cfg->line = lineno;

	return cfg;
}

/*
  Parse a configuration file and put the results in the configuration tree
  starting at *base.
*/
bool read_config_file(splay_tree_t *config_tree, const char *fname, bool verbose) {
	FILE *fp;
	char buffer[MAX_STRING_SIZE];
	char *line;
	int lineno = 0;
	bool ignore = false;
	config_t *cfg;
	bool result = false;

	fp = fopen(fname, "r");

	if(!fp) {
		logger(verbose ? DEBUG_ALWAYS : DEBUG_CONNECTIONS, LOG_ERR, "Cannot open config file %s: %s", fname, strerror(errno));
		return false;
	}

	for(;;) {
		line = readline(fp, buffer, sizeof(buffer));

		if(!line) {
			if(feof(fp)) {
				result = true;
			}

			break;
		}

		lineno++;

		if(!*line || *line == '#') {
			continue;
		}

		if(ignore) {
			if(!strncmp(line, "-----END", 8)) {
				ignore = false;
			}

			continue;
		}

		if(!strncmp(line, "-----BEGIN", 10)) {
			ignore = true;
			continue;
		}

		cfg = parse_config_line(line, fname, lineno);

		if(!cfg) {
			break;
		}

		config_add(config_tree, cfg);
	}

	fclose(fp);

	return result;
}

void read_config_options(splay_tree_t *config_tree, const char *prefix) {
	size_t prefix_len = prefix ? strlen(prefix) : 0;

	for(const list_node_t *node = cmdline_conf.tail; node; node = node->prev) {
		const config_t *cfg = node->data;
		config_t *new;

		if(!prefix) {
			if(strchr(cfg->variable, '.')) {
				continue;
			}
		} else {
			if(strncmp(prefix, cfg->variable, prefix_len) ||
			                cfg->variable[prefix_len] != '.') {
				continue;
			}
		}

		new = new_config();

		if(prefix) {
			new->variable = xstrdup(cfg->variable + prefix_len + 1);
		} else {
			new->variable = xstrdup(cfg->variable);
		}

		new->value = xstrdup(cfg->value);
		new->file = NULL;
		new->line = cfg->line;

		config_add(config_tree, new);
	}
}

bool read_server_config(splay_tree_t *config_tree) {
	char fname[PATH_MAX];

	read_config_options(config_tree, NULL);

	snprintf(fname, sizeof(fname), "%s" SLASH "tinc.conf", confbase);

	if(!read_config_file(config_tree, fname, true)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Failed to read `%s': %s", fname, strerror(errno));
		return false;
	}

	// We will try to read the conf files in the "conf.d" dir, if it exists
	char dname[PATH_MAX];
	snprintf(dname, sizeof(dname), "%s" SLASH "conf.d", confbase);
	DIR *dir = opendir(dname);

	if(!dir) {
		if(errno == ENOENT) {
			return true;
		}

		logger(DEBUG_ALWAYS, LOG_ERR, "Failed to read `%s': %s", dname, strerror(errno));
		return false;
	}

	// We list all the files in it
	struct dirent *ep;

	while((ep = readdir(dir))) {
		size_t l = strlen(ep->d_name);

		// And we try to read the ones that end with ".conf"
		if(l > 5 && !strcmp(".conf", & ep->d_name[ l - 5 ])) {
			if((size_t)snprintf(fname, sizeof(fname), "%s" SLASH "%s", dname, ep->d_name) >= sizeof(fname)) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Pathname too long: %s/%s", dname, ep->d_name);
				closedir(dir);
				return false;
			}

			if(!read_config_file(config_tree, fname, true)) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Failed to read `%s': %s", fname, strerror(errno));
				closedir(dir);
				return false;
			}
		}
	}

	closedir(dir);
	return true;
}

bool read_host_config(splay_tree_t *config_tree, const char *name, bool verbose) {
	read_config_options(config_tree, name);

	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);
	return read_config_file(config_tree, fname, verbose);
}

bool append_config_file(const char *name, const char *key, const char *value) {
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);

	FILE *fp = fopen(fname, "a");

	if(!fp) {
		logger(DEBUG_ALWAYS, LOG_DEBUG, "Cannot open config file %s: %s", fname, strerror(errno));
		return false;
	}

	fprintf(fp, "\n# The following line was automatically added by tinc\n%s = %s\n", key, value);
	fclose(fp);
	return true;
}
