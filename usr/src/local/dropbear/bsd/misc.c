/* Functions that 2.11BSD's C library does not have. */
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include "random.h"

void *
memmove(void *to, const void *from, size_t n)
{
	register char *d = to;
	register const char *s = from;

	if (d > s && d < s + n)
		while (n--)
			d[n] = s[n];
	else
		memcpy(to, from, n);
	return (to);
}

size_t
strnlen(const char *s, size_t max)
{
	size_t n;

	for (n = 0; n < max && s[n]; n++)
		;
	return (n);
}

int
inet_aton(const char *s, struct in_addr *a)
{
	const char *p = s;
	unsigned v;
	int i;
	unsigned char *b = (unsigned char *)a;

	for (i = 0; i < 4; i++) {
		if (*p < '0' || *p > '9')
			return (0);
		for (v = 0; *p >= '0' && *p <= '9'; p++)
			if ((v = v * 10 + *p - '0') > 255)
				return (0);
		if (*p++ != (i < 3 ? '.' : '\0'))
			return (0);
		b[i] = v;
	}
	return (1);
}

/* only for its low bits, as a little more randomness */
long
clock(void)
{
	struct rusage r;

	getrusage(RUSAGE_SELF, &r);
	return (r.ru_utime.tv_sec * 1000000L + r.ru_utime.tv_usec);
}

/* both devices wait until the kernel has enough randomness */
int
getrandom(void *buf, size_t n, unsigned flags)
{
	int fd, r, e;

	fd = open("/dev/urandom", flags & GRND_NONBLOCK ? O_RDONLY | O_NONBLOCK : O_RDONLY, 0);
	if (fd < 0)
		return (-1);
	r = read(fd, buf, n);
	e = errno;
	close(fd);
	errno = e;
	return (r);
}

/*
 * Leave the terminal, for a process group of its own.  The number of the
 * group is not 0: a process with that would get the next terminal it opens.
 */
int
setsid(void)
{
	int fd;

	if ((fd = open("/dev/tty", O_RDWR, 0)) >= 0) {
		ioctl(fd, TIOCNOTTY, (char *)0);
		close(fd);
	}
	setpgrp(0, getpid());
	return (getpid());
}

/* a signal does not end it early, so nothing is left over */
int
nanosleep(const struct timespec *t, struct timespec *left)
{
	usleep(t->tv_sec * 1000000L + t->tv_nsec / 1000);
	return (0);
}
