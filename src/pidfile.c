#include "system.h"

#include "pidfile.h"
#include "names.h"

pidfile_t *read_pidfile(void) {
	FILE *f = fopen(pidfilename, "r");

	if(!f) {
		return NULL;
	}

	pidfile_t *pf = malloc(sizeof(pidfile_t));
	int read = fscanf(f, "%20d %64s %128s port %128s", &pf->pid, pf->cookie, pf->host, pf->port);
	fclose(f);

	if(read != 4) {
		free(pf);
		pf = NULL;
	}

	return pf;
}


bool write_pidfile(const char *controlcookie, const char *address) {
	const mode_t mask = umask(0);
	umask(mask | 077);
	FILE *f = fopen(pidfilename, "w");
	umask(mask);

	if(!f) {
		return false;
	}

	bool written = fprintf(f, "%d %s %s\n", (int)getpid(), controlcookie, address) > 0;

	if(fclose(f)) {
		written = false;
	}

	if(!written) {
		/* Do not leave half a file */
		int error = errno;
		unlink(pidfilename);
		errno = error;
	}

	return written;
}
