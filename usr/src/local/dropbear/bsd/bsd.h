/* What Dropbear needs that 2.11BSD's headers do not have. */
#include <sys/types.h>
#include <stdint.h>
#define inline
#define socklen_t int
#define INET6_ADDRSTRLEN 46
#define NI_MAXHOST 256
#define NI_MAXSERV 32
typedef long suseconds_t;
#define SHUT_RD 0
#define SHUT_WR 1
#define SHUT_RDWR 2
struct in_addr;
void *memmove(void *, const void *, size_t);
size_t strnlen(const char *, size_t);
int inet_aton(const char *, struct in_addr *);
long clock(void);
int setsid(void);
struct timespec;
int nanosleep(const struct timespec *, struct timespec *);
