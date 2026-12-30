/*
 * /dev/random: random numbers for keys (random(4)).
 *
 * What is random is when things happen.  intr (machdep.c) calls rndintr
 * for each interrupt but the clock's, and rndintr mixes the count of the
 * clock's timer, which changes 1.19 million times a second, into a pool.
 * A read hashes the pool into a key with BLAKE2s (mch_b2s.s), and the key
 * and a counter into what it returns.  Then it replaces the key by a hash
 * of it, so that the kernel's memory does not tell what was read before.
 *
 * Until RNDNEED bits have been counted, a read waits.  Only input counts:
 * keys, the mouse, and what the network and the serial ports receive.
 * Their drivers call rndinput.  A disk does not count.  In an emulator it
 * interrupts at the same times in each boot from the same disk, and two
 * such boots read the same numbers when it counted.
 */
#include "param.h"
#include "user.h"
#include "systm.h"
#include "kernel.h"
#include "errno.h"
#include "inode.h"
#include "../machine/random.h"

#define	TIMER0		0x40		/* as in clock.c */
#define	TIMER_MODE	0x43
#define	TIMER_RATE	1193182L

#define	RNDNEED		128		/* bits that make a key */
#define	RNDDIFF		32		/* counts: 13 microseconds */
#define	RNDMAX		4		/* bits an input counts for, at most */

#define	MIX_POOL	1		/* what a hash is for: the pool, */
#define	MIX_WRITE	2		/*   a write, */
#define	MIX_KEY		3		/*   the next key, */
#define	MIX_OUT		4		/*   or what a read returns */

static u_int pool[32];
static u_int pooli;
static u_int key[16];
static u_int bits;			/* counted so far */
static u_int lastt[NRND], lastd[NRND];	/* count, and difference */

/*
 * Mix the timer's count and n into the pool, and return the count.
 * Called with interrupts off, so nothing comes between its two halves.
 */
u_int
rndintr(n)
	int n;
{
	register u_int t, d;

	outb(TIMER_MODE, 0);		/* latch channel 0's count */
	t = inb(TIMER0);
	t |= inb(TIMER0) << 8;
	d = pool[pooli];
	pool[pooli] = (d << 7 | d >> 9) ^ (t + (lbolt << 10) + n);
	pooli = (pooli + 1) & 31;
	return (t);
}

/*
 * There is input from line (random.h).  Count bits for it, more the
 * further its time is from what the last two on the line foretell.
 *
 * The timer counts from tick down to 0, by twos and so twice in each tick
 * of the clock.  Differences are taken modulo tick, where input at an
 * even interval has the same one each time, and counts for nothing.
 */
void
rndinput(line)
	register int line;
{
	register u_int d, n;
	u_int t, dd, tick;
	int s;

	if (bits >= RNDNEED)
		return;
	s = intsoff();
	t = rndintr(line);
	intson(s);
	tick = TIMER_RATE / hz;
	d = lastt[line] - t;
	if ((int)d < 0)
		d += tick;
	dd = d - lastd[line];
	if ((int)dd < 0)
		dd += tick;
	lastt[line] = t;
	lastd[line] = d;
	d = MIN(d, tick - d);
	dd = MIN(dd, tick - dd);
	d = MIN(d, dd);
	for (n = 0; n < RNDMAX && d >= RNDDIFF; n++)
		d >>= 1;
	bits += n;
}

/*
 * key = a hash of the key, why, the time and the 64 bytes at p, if any.
 */
static
rndmix(why, p)
	int why;
	u_int *p;
{
	u_int b[32], h[16];

	bzero((caddr_t)b, sizeof (b));
	bcopy((caddr_t)key, (caddr_t)b, sizeof (key));
	b[16] = why;
	b[17] = lbolt;
	*(long *)&b[18] = time.tv_sec;
	b2sblock(h, b, 64, p == 0);
	if (p)
		b2sblock(h, p, 128, 1);
	bcopy((caddr_t)h, (caddr_t)key, sizeof (key));
}

/*
 * Wait until there is enough to make a key of.
 */
rndwait(flag)
	int flag;
{
	int error;

	while (bits < RNDNEED) {
		if (flag & IO_NDELAY)
			return (EWOULDBLOCK);
		error = tsleep((caddr_t)&bits, PWAIT | PCATCH, hz);
		if (error && error != EWOULDBLOCK)
			return (error);
	}
	return (0);
}

/*
 * Put n random bytes at buf.
 */
rndfill(buf, n)
	register char *buf;
	register u_int n;
{
	u_int b[32], h[16];
	register u_int c;

	bcopy((caddr_t)pool, (caddr_t)b, sizeof (pool));
	rndmix(MIX_POOL, b);
	bzero((caddr_t)b, sizeof (b));
	bcopy((caddr_t)key, (caddr_t)b, sizeof (key));
	b[16] = MIX_OUT;
	for (; n; n -= c, buf += c) {
		c = MIN(n, sizeof (h));
		b[17]++;
		b2sblock(h, b, 64, 1);
		bcopy((caddr_t)h, buf, c);
	}
	rndmix(MIX_KEY, (u_int *)0);
}

/*
 * Mix in n bytes, at most 64, that a process wrote.  They do not count
 * towards RNDNEED: they may be anything.
 */
rndwrite(buf, n)
	char *buf;
	u_int n;
{
	u_int b[32];

	bzero((caddr_t)b, sizeof (b));
	bcopy(buf, (caddr_t)b, n);
	rndmix(MIX_WRITE, b);
}
