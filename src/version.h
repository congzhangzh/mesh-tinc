#ifndef TINC_VERSION_H
#define TINC_VERSION_H

/*
    version.h -- header for version.c
    Copyright (C) 2014      Etienne Dechamps <etienne@edechamps.fr>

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

extern const char *const BUILD_DATE;
extern const char *const BUILD_TIME;
extern const char *const BUILD_VERSION;

/* PathOrder's entry names, printed by tincd --version and tinc --version: tools that write
   PathOrder lines look for this exact line before they use these names */
#define PATH_ORDER_NAMES_LINE "PathOrder names: udp6 udp4 tcp6 tcp4\n"

#endif
