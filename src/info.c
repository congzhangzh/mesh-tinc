/*
    info.c -- Show information about a node, subnet or address
    Copyright (C) 2012-2022 Guus Sliepen <guus@tinc-vpn.org>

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

#include "control_common.h"
#include "info.h"
#include "logger.h"
#include "subnet.h"
#include "tincctl.h"
#include "utils.h"

void logger(debug_t level, int priority, const char *format, ...) {
	(void)level;
	(void)priority;
	va_list ap;

	va_start(ap, format);
	vfprintf(stderr, format, ap);
	va_end(ap);

	fputc('\n', stderr);
}

char *strip_weight(char *netstr) {
	size_t len = strlen(netstr);

	if(len >= 3 && !strcmp(netstr + len - 3, "#10")) {
		netstr[len - 3] = 0;
	}

	return netstr;
}

/* PathOrder, from the two dump nodes fields: "<source>:<entries>[!<why ignored>]" and the path in use */
static void print_path_order(bool have_path, char *list, const char *inuse) {
	if(!have_path) {
		printf("Path order:   unknown (this tincd does not send it)\n");
		return;
	}

	char *why = strchr(list, '!');

	if(why) {
		*why++ = 0;
	}

	char *entries = strchr(list, ':');

	if(entries) {
		*entries++ = 0;
	} else {
		entries = list;
	}

	const char *source = !strcmp(list, "host") ? "PathOrder in its host file"
	                     : !strcmp(list, "node") ? "PathOrder in tinc.conf or conf.d"
	                     : !strcmp(list, "default") ? "default"
	                     : "no PathOrder: what AddressFamily and DirectPath amount to";
	/* udp6,udp4 in the dump, "udp6, udp4" for people */
	printf("Path order:   ");

	for(const char *p = entries; *p; p++) {
		fputs(*p == ',' ? ", " : (char[]) {
			*p, 0
		}, stdout);
	}

	printf(" (%s)\n", source);

	if(why) {
		const char *reason = !strcmp(why, "bad") ? "not a valid list"
		                     : !strcmp(why, "empty") ? "no entry in this node's address families"
		                     : !strcmp(why, "no-listen") ? "none of the listen addresses is in its families"
		                     : why;
		printf("PathOrder ignored: %s (see the log)\n", reason);
	}

	if(strcmp(inuse, "-")) {
		printf("Path in use:  %s\n", inuse);
	}
}

/* The round trip time of the path in use (milliseconds), or why there is none */
static void print_rtt(bool have_path, const char *inuse, int rtt) {
	if(rtt != -1) {
		printf("RTT:          %d.%03d\n", rtt / 1000, rtt % 1000);
	} else if(!have_path) {
		return;         // An older tincd: it does not say which path is in use
	} else if(!strncmp(inuse, "relay:", 6)) {
		printf("RTT:          unknown, not measured through a relay (%s)\n", inuse + 6);
	} else if(!strcmp(inuse, "none")) {
		printf("RTT:          unknown, no path is up\n");
	} else {
		printf("RTT:          unknown, no probe on %s was answered yet\n", inuse);
	}
}

/* One direction: "<lost>/<sent>/<seconds ago>", or "-" while there is no result yet */
static void print_loss_part(const char *what, const char *part) {
	unsigned long lost, sent;
	long ago;

	if(sscanf(part, "%lu/%lu/%ld", &lost, &sent, &ago) == 3 && sent) {
		printf("%s %lu.%lu %% of %lu (%ld s ago)", what, lost * 100 / sent, lost * 1000 / sent % 10, sent, ago);
	} else {
		printf("%s not known yet", what);
	}
}

/* How much of the data that goes straight between us and it by UDP gets lost: "udp4,to:...,from:...;udp6,..." */
static void print_loss(char *list) {
	if(!strcmp(list, "-")) {
		return;
	}

	for(char *family = strtok(list, ";"); family; family = strtok(NULL, ";")) {
		char *to = strstr(family, ",to:");
		char *from = strstr(family, ",from:");
		char *way = strstr(family, ",way:");

		/* The pair: only our own data to it, by whatever way */
		if(to && way && way < to) {
			*to = 0;
			char *over = strchr(way + 5, ':');

			if(over) {
				*over++ = 0;
			}

			char *rtt = over ? strstr(over, ",rtt:") : NULL;

			if(rtt) {
				*rtt = 0;
				rtt += 5;
			}

			printf("Lost, all our data, now by %s over %s: ", way + 5, over ? over : "?");

			if(!strcmp(to + 4, "silent")) {
				printf("it does not tell any more what arrives\n");
			} else {
				print_loss_part("to it", to + 4);

				if(rtt) {
					printf(", round trip %s ms", rtt);
				}

				putchar('\n');
			}

			continue;
		}

		if(!to || !from) {
			continue;
		}

		*to = *from = 0;
		printf("Lost, %s:   ", family);
		print_loss_part("to it", to + 4);
		print_loss_part(", from it", from + 6);
		putchar('\n');
	}
}

static int info_node(int fd, const char *item) {
	// Check the list of nodes
	sendline(fd, "%d %d %s", CONTROL, REQ_DUMP_NODES, item);

	bool found = false;
	char line[4096];

	char node[4096];
	char id[4096];
	char from[4096];
	char to[4096];
	char subnet[4096];
	char host[4096];
	char port[4096];
	char via[4096];
	char nexthop[4096];
	char datasuite[4096];
	char metasuite[4096];
	char pathlist[4096];
	char pathuse[4096];
	char loss[4096] = "-";
	bool have_suites = false;
	bool have_path = false;
	int code, req, cipher, digest, maclength, compression, distance;
	short int pmtu, minmtu, maxmtu;
	unsigned int options;
	union {
		node_status_t bits;
		uint32_t raw;
	} status_union;
	node_status_t status;
	long int last_state_change;
	int rtt;
	uint64_t in_packets, in_bytes, out_packets, out_bytes;

	while(recvline(fd, line, sizeof(line))) {
		int n = sscanf(line, "%d %d %4095s %4095s %4095s port %4095s %d %d %d %d %x %"PRIx32" %4095s %4095s %d %hd %hd %hd %ld %d %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %4095s %4095s %4095s %4095s %4095s", &code, &req, node, id, host, port, &cipher, &digest, &maclength, &compression, &options, &status_union.raw, nexthop, via, &distance, &pmtu, &minmtu, &maxmtu, &last_state_change, &rtt, &in_packets, &in_bytes, &out_packets, &out_bytes, datasuite, metasuite, pathlist, pathuse, loss);

		if(n == 2) {
			break;
		}

		// Older versions of tincd do not send the cipher suites, the PathOrder fields, nor what is lost
		if(n != 24 && n != 26 && n != 28 && n != 29) {
			fprintf(stderr, "Unable to parse node dump from tincd.\n");
			return 1;
		}

		if(!strcmp(node, item)) {
			found = true;
			have_suites = n >= 26;
			have_path = n >= 28;
			break;
		}
	}

	if(!found) {
		fprintf(stderr, "Unknown node %s.\n", item);
		return 1;
	}

	while(recvline(fd, line, sizeof(line))) {
		if(sscanf(line, "%d %d %4095s", &code, &req, node) == 2) {
			break;
		}
	}

	printf("Node:         %s\n", item);
	printf("Node ID:      %s\n", id);
	printf("Address:      %s port %s\n", host, port);

	char timestr[32] = "never";
	time_t lsc_time = last_state_change;

	if(last_state_change) {
		strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", localtime(&lsc_time));
	}

	status = status_union.bits;

	if(status.reachable) {
		printf("Online since: %s\n", timestr);
	} else {
		printf("Last seen:    %s\n", timestr);
	}

	printf("Status:      ");

	if(status.validkey) {
		printf(" validkey");
	}

	if(status.visited) {
		printf(" visited");
	}

	if(status.reachable) {
		printf(" reachable");
	}

	if(status.indirect) {
		printf(" indirect");
	}

	if(status.sptps) {
		printf(" sptps");
	}

	if(status.udp_confirmed) {
		printf(" udp_confirmed");
	}

	if(status.udp_pinned) {
		printf(" udp_pinned");
	}

	printf("\n");

	printf("Options:     ");

	if(options & OPTION_INDIRECT) {
		printf(" indirect");
	}

	if(options & OPTION_TCPONLY) {
		printf(" tcponly");
	}

	if(options & OPTION_PMTU_DISCOVERY) {
		printf(" pmtu_discovery");
	}

	if(options & OPTION_CLAMP_MSS) {
		printf(" clamp_mss");
	}

	printf("\n");
	printf("Protocol:     %d.%d\n", PROT_MAJOR, OPTION_VERSION(options));

	if(have_suites) {
		printf("Cipher suite: data %s, meta %s\n", datasuite, metasuite);
	}

	print_path_order(have_path, pathlist, pathuse);

	printf("Reachability: ");

	if(!strcmp(host, "MYSELF")) {
		printf("can reach itself\n");
	} else if(!status.reachable) {
		printf("unreachable\n");
	} else if(strcmp(via, item)) {
		printf("indirectly via %s\n", via);
	} else if(!status.validkey) {
		printf("unknown\n");
	} else if(minmtu > 0) {
		printf("directly with UDP\nPMTU:         %d\n", pmtu);
	} else if(!strcmp(nexthop, item)) {
		printf("directly with TCP\n");
	} else {
		printf("none, forwarded via %s\n", nexthop);
	}

	if(strcmp(host, "MYSELF") && status.reachable) {
		print_rtt(have_path, pathuse, rtt);
		print_loss(loss);
	}

	printf("RX:           %"PRIu64" packets  %"PRIu64" bytes\n", in_packets, in_bytes);
	printf("TX:           %"PRIu64" packets  %"PRIu64" bytes\n", out_packets, out_bytes);

	// List edges
	printf("Edges:       ");
	sendline(fd, "%d %d %s", CONTROL, REQ_DUMP_EDGES, item);

	while(recvline(fd, line, sizeof(line))) {
		int n = sscanf(line, "%d %d %4095s %4095s", &code, &req, from, to);

		if(n == 2) {
			break;
		}

		if(n != 4) {
			fprintf(stderr, "Unable to parse edge dump from tincd.\n%s\n", line);
			return 1;
		}

		if(!strcmp(from, item)) {
			printf(" %s", to);
		}
	}

	printf("\n");

	// List subnets
	printf("Subnets:     ");
	sendline(fd, "%d %d %s", CONTROL, REQ_DUMP_SUBNETS, item);

	while(recvline(fd, line, sizeof(line))) {
		int n = sscanf(line, "%d %d %4095s %4095s", &code, &req, subnet, from);

		if(n == 2) {
			break;
		}

		if(n != 4) {
			fprintf(stderr, "Unable to parse subnet dump from tincd.\n");
			return 1;
		}

		if(!strcmp(from, item)) {
			printf(" %s", strip_weight(subnet));
		}
	}

	printf("\n");

	return 0;
}

static int info_subnet(int fd, const char *item) {
	subnet_t subnet, find;

	if(!str2net(&find, item)) {
		fprintf(stderr, "Could not parse subnet or address '%s'.\n", item);
		return 1;
	}

	bool address = !strchr(item, '/');
	bool weight = strchr(item, '#');
	bool found = false;

	char line[4096];
	char netstr[4096];
	char owner[4096];

	int code, req;

	sendline(fd, "%d %d %s", CONTROL, REQ_DUMP_SUBNETS, item);

	while(recvline(fd, line, sizeof(line))) {
		int n = sscanf(line, "%d %d %4095s %4095s", &code, &req, netstr, owner);

		if(n == 2) {
			break;
		}

		if(n != 4 || !str2net(&subnet, netstr)) {
			fprintf(stderr, "Unable to parse subnet dump from tincd.\n");
			return 1;
		}

		if(find.type != subnet.type) {
			continue;
		}

		if(weight) {
			if(find.weight != subnet.weight) {
				continue;
			}
		}

		if(find.type == SUBNET_IPV4) {
			if(address) {
				if(maskcmp(&find.net.ipv4.address, &subnet.net.ipv4.address, subnet.net.ipv4.prefixlength)) {
					continue;
				}
			} else {
				if(find.net.ipv4.prefixlength != subnet.net.ipv4.prefixlength) {
					continue;
				}

				if(memcmp(&find.net.ipv4.address, &subnet.net.ipv4.address, sizeof(subnet.net.ipv4.address))) {
					continue;
				}
			}
		} else if(find.type == SUBNET_IPV6) {
			if(address) {
				if(maskcmp(&find.net.ipv6.address, &subnet.net.ipv6.address, subnet.net.ipv6.prefixlength)) {
					continue;
				}
			} else {
				if(find.net.ipv6.prefixlength != subnet.net.ipv6.prefixlength) {
					continue;
				}

				if(memcmp(&find.net.ipv6.address, &subnet.net.ipv6.address, sizeof(subnet.net.ipv6.address))) {
					continue;
				}
			}
		}

		if(find.type == SUBNET_MAC) {
			if(memcmp(&find.net.mac.address, &subnet.net.mac.address, sizeof(subnet.net.mac.address))) {
				continue;
			}
		}

		found = true;
		printf("Subnet: %s\n", strip_weight(netstr));
		printf("Owner:  %s\n", owner);
	}

	if(!found) {
		if(address) {
			fprintf(stderr, "Unknown address %s.\n", item);
		} else {
			fprintf(stderr, "Unknown subnet %s.\n", item);
		}

		return 1;
	}

	return 0;
}

int info(int fd, const char *item) {
	if(check_id(item)) {
		return info_node(fd, item);
	}

	if(strchr(item, '.') || strchr(item, ':')) {
		return info_subnet(fd, item);
	}

	fprintf(stderr, "Argument is not a node name, subnet or address.\n");
	return 1;
}
