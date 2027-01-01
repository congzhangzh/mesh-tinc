/*
    script.c -- call an external script
    Copyright (C) 1999-2005 Ivo Timmermans,
                  2000-2022 Guus Sliepen <guus@tinc-vpn.org>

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

#ifdef HAVE_POSIX_SPAWN
#include <spawn.h>
#endif

#include "conf.h"
#include "device.h"
#include "logger.h"
#include "names.h"
#include "script.h"
#include "xalloc.h"
#include "sandbox.h"

#ifdef HAVE_POSIX_SPAWN

extern char **environ;

/* Do these two start with the same "NAME="? */
static bool same_variable(const char *a, const char *b) {
	size_t len = strcspn(a, "=");
	return !strncmp(a, b, len) && (b[len] == '=' || !b[len]);
}

/* What tincd has in its own environment, but with the variables in env instead of those with the same name */
static char **script_environment(const environment_t *env) {
	size_t count = 0;

	while(environ && environ[count]) {
		count++;
	}

	char **result = xzalloc((count + env->n + 1) * sizeof(*result));
	size_t n = 0;

	for(size_t i = 0; i < count; i++) {
		bool replaced = false;

		for(int j = 0; j < env->n && !replaced; j++) {
			replaced = same_variable(env->entries[j], environ[i]);
		}

		if(!replaced) {
			result[n++] = environ[i];
		}
	}

	for(int i = 0; i < env->n; i++) {
		bool replaced = false;

		for(int j = i + 1; j < env->n && !replaced; j++) {
			replaced = same_variable(env->entries[j], env->entries[i]);
		}

		if(!replaced) {
			result[n++] = env->entries[i];
		}
	}

	return result;
}

/* As system(), but the environment is for the script only. tincd's own must not change while it
   runs: the thread that looks up names (lookup.c) may be reading it in the C library. */
static int run_command(const char *command, const environment_t *env) {
#ifdef __ANDROID__
	static const char shell[] = "/system/bin/sh";
#else
	static const char shell[] = "/bin/sh";
#endif
	char *argv[] = {"sh", "-c", (char *)command, NULL};
	struct sigaction ignore = {0}, old_int, old_quit;
	sigset_t block, old_mask, defaults;
	posix_spawnattr_t attr;
	pid_t pid;
	int status = -1;

	ignore.sa_handler = SIG_IGN;
	sigemptyset(&ignore.sa_mask);
	sigaction(SIGINT, &ignore, &old_int);
	sigaction(SIGQUIT, &ignore, &old_quit);
	sigemptyset(&block);
	sigaddset(&block, SIGCHLD);
	sigprocmask(SIG_BLOCK, &block, &old_mask);

	sigemptyset(&defaults);

	if(old_int.sa_handler != SIG_IGN) {
		sigaddset(&defaults, SIGINT);
	}

	if(old_quit.sa_handler != SIG_IGN) {
		sigaddset(&defaults, SIGQUIT);
	}

	posix_spawnattr_init(&attr);
	posix_spawnattr_setsigmask(&attr, &old_mask);
	posix_spawnattr_setsigdefault(&attr, &defaults);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);

	char **environment = script_environment(env);
	int err = posix_spawn(&pid, shell, NULL, &attr, argv, environment);
	free(environment);
	posix_spawnattr_destroy(&attr);

	if(!err) {
		while(waitpid(pid, &status, 0) < 0) {
			if(errno != EINTR) {
				err = errno;
				status = -1;
				break;
			}
		}
	}

	sigaction(SIGINT, &old_int, NULL);
	sigaction(SIGQUIT, &old_quit, NULL);
	sigprocmask(SIG_SETMASK, &old_mask, NULL);

	if(err) {
		errno = err;
	}

	return status;
}

#else

#ifdef HAVE_PUTENV
static void unputenv(const char *p) {
	const char *e = strchr(p, '=');

	if(!e) {
		return;
	}

	ptrdiff_t len = e - p;
#ifndef HAVE_UNSETENV
#ifdef HAVE_WINDOWS
	// Windows requires putenv("FOO=") to unset %FOO%
	len++;
#endif
#endif
	char *var = alloca(len + 1);
	strncpy(var, p, len);
	var[len] = 0;
#ifdef HAVE_UNSETENV
	unsetenv(var);
#else
	// We must keep what we putenv() around in memory.
	// To do this without memory leaks, keep things in a list and reuse if possible.
	static list_t list = {0};

	for list_each(char, data, &list) {
		if(!strcmp(data, var)) {
			putenv(data);
			return;
		}
	}

	char *data = xstrdup(var);
	list_insert_tail(&list, data);
	putenv(data);
#endif
}
#else
static void putenv(const char *p) {}
static void unputenv(const char *p) {}
#endif

/* Here tincd's own environment changes while the script runs. On Windows that does not disturb
   the thread that looks up names (lookup.c): the system guards its environment with a lock. */
static int run_command(const char *command, const environment_t *env) {
	for(int i = 0; i < env->n; i++) {
		putenv(env->entries[i]);
	}

	int status = system(command);

	for(int i = 0; i < env->n; i++) {
		unputenv(env->entries[i]);
	}

	return status;
}

#endif

static const int min_env_size = 10;

int environment_add(environment_t *env, const char *format, ...) {
	if(env->n >= env->size) {
		env->size = env->n ? env->n * 2 : min_env_size;
		env->entries = xrealloc(env->entries, env->size * sizeof(*env->entries));
	}

	if(format) {
		va_list ap;
		va_start(ap, format);

		if(vasprintf(&env->entries[env->n], format, ap) == -1) {
			// Assume we are out of memory.
			abort();
		}

		va_end(ap);
	} else {
		env->entries[env->n] = NULL;
	}

	return env->n++;
}

void environment_update(environment_t *env, int pos, const char *format, ...) {
	free(env->entries[pos]);
	va_list ap;
	va_start(ap, format);

	if(vasprintf(&env->entries[pos], format, ap) == -1) {
		abort();
	}

	va_end(ap);
}

void environment_init(environment_t *env) {
	env->n = 0;
	env->size = min_env_size;
	env->entries = xzalloc(env->size * sizeof(*env->entries));

	if(netname) {
		environment_add(env, "NETNAME=%s", netname);
	}

	if(myname) {
		environment_add(env, "NAME=%s", myname);
	}

	if(device) {
		environment_add(env, "DEVICE=%s", device);
	}

	if(iface) {
		environment_add(env, "INTERFACE=%s", iface);
	}

	if(debug_level >= 0) {
		environment_add(env, "DEBUG=%d", debug_level);
	}
}

void environment_exit(environment_t *env) {
	for(int i = 0; i < env->n; i++) {
		free_string(env->entries[i]);
	}

	free(env->entries);
}

bool execute_script(const char *name, environment_t *env) {
	if(!sandbox_can(START_PROCESSES, RIGHT_NOW)) {
		return false;
	}

	char scriptname[PATH_MAX];
	char *command;

	/* Not set yet while tincd has not read ScriptsExtension */
	const char *extension = scriptextension ? scriptextension : "";

	snprintf(scriptname, sizeof(scriptname), "%s" SLASH "%s%s", confbase, name, extension);

	/* First check if there is a script */

#ifdef HAVE_WINDOWS

	if(!*extension) {
		const char *pathext = getenv("PATHEXT");

		if(!pathext) {
			pathext = ".COM;.EXE;.BAT;.CMD";
		}

		size_t pathlen = strlen(pathext);
		size_t scriptlen = strlen(scriptname);

		const size_t fullnamelen = scriptlen + pathlen + 1;
		char *fullname = alloca(fullnamelen);
		char *ext = fullname + scriptlen;
		strncpy(fullname, scriptname, fullnamelen);

		const char *p = pathext;
		bool found = false;

		while(p && *p) {
			const char *q = strchr(p, ';');

			if(q) {
				memcpy(ext, p, q - p);
				ext[q - p] = 0;
				q++;
			} else {
				strncpy(ext, p, pathlen + 1);
			}

			found = !access(fullname, F_OK);

			if(found) {
				break;
			}

			p = q;
		}

		if(!found) {
			return true;
		}
	} else
#endif

		if(access(scriptname, F_OK)) {
			return true;
		}

	logger(DEBUG_STATUS, LOG_INFO, "Executing script %s", name);

	if(scriptinterpreter) {
		xasprintf(&command, "%s \"%s\"", scriptinterpreter, scriptname);
	} else {
		xasprintf(&command, "\"%s\"", scriptname);
	}

	int status = run_command(command, env);

	free(command);

	if(status != -1) {
#ifdef WEXITSTATUS

		if(WIFEXITED(status)) {          /* Child exited by itself */
			if(WEXITSTATUS(status)) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Script %s exited with non-zero status %d",
				       name, WEXITSTATUS(status));
				return false;
			}
		} else if(WIFSIGNALED(status)) { /* Child was killed by a signal */
			logger(DEBUG_ALWAYS, LOG_ERR, "Script %s was killed by signal %d (%s)",
			       name, WTERMSIG(status), strsignal(WTERMSIG(status)));
			return false;
		} else {                         /* Something strange happened */
			logger(DEBUG_ALWAYS, LOG_ERR, "Script %s terminated abnormally", name);
			return false;
		}

#endif
	} else {
		logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "system", strerror(errno));
		return false;
	}

	return true;
}
