/*
 * Western Digital EtherCard Plus, the WD8003E (docs/network.md).
 *
 * The card is a DP8390 controller, which dp8390.c drives, at 16 ports
 * above the card's own registers.  Its 8K of buffer memory, from 0 in
 * the controller's addresses, shows in a window in the PC's memory.  A
 * register sets the window's address and turns the window on.
 *
 * The probe only reads until it has seen the card.  The station address
 * PROM is eight bytes, the address, the card's type and a checksum, and
 * their sum is 0xff.  The later cards of the family have the same PROM
 * with another type.  They are passed over: they have not been tried.
 *
 * Jumpers set the card's I/O port and interrupt request line.  Nothing on
 * the card tells which line that is, so the driver makes the card
 * request an interrupt and looks for the line, unless weirq sets it.
 */

#include "we.h"
#if NWE > 0

#include "param.h"
#include "mbuf.h"
#include "socket.h"

#include "../net/if.h"
#include "../netinet/in.h"
#include "../netinet/if_ether.h"

#include "dp8390reg.h"
#include "dp8390var.h"

/* the card's own registers */
#define	WE_MSR		0x00		/* w: the memory window */
#define	WE_PROM		0x08		/* r: station address, type, checksum */
#define	WE_TYPE		0x0e		/* r: the type, in the PROM */
#define	WE_DP		0x10		/* the controller's registers */
#define	WE_NPORT	0x20

/* MSR: bits 13 to 18 of the window's address, and */
#define	MSR_ON		0x40		/* the window on */
#define	MSR_RST		0x80		/* reset the controller */
#define	MSR_ADDR(mem)	((int)((mem) >> 13) & 0x3f)

#define	TYPE_WD8003E	0x03

#define	WE_MEMSIZE	0x2000

/*
 * weport lists the I/O ports to look for cards at, in order.  weirq gives
 * each unit's interrupt request line, or 0 to have the driver find it.
 * A card set to line 2 requests on line 9.  wemem gives the address of
 * each unit's window, or 0 to have the driver take the first of wemems
 * where there is nothing else.  (patchable: weirq and wemem have a value
 * here, 0, so that they are in the kernel's file)
 */
int	weport[] = { 0x300, 0x280, 0x240, 0x380, 0 };
int	weirq[NWE] = { 0 };
#define	WE_IRQ		3		/* if it cannot be found */
long	wemem[NWE] = { 0 };
long	wemems[] = { 0xd0000L, 0xd4000L, 0xd8000L, 0xdc000L, 0xcc000L,
		    0xc8000L, 0 };

struct	dp_softc we_softc[NWE];

/* ds_port is the controller's first register, so the card's is */
#define	we_port(sc)	((sc)->ds_port - WE_DP)

/*
 * The window is part of a 64K segment, so that one segment serves for
 * every address in the same 64K.  ds_flags is the window's page in it.
 */
#define	we_win(sc, addr) \
	((char __far *)UADDR((sc)->ds_sel, ((sc)->ds_flags << 8) + (addr)))

int	weintr(), weinit(), wewatch();

static void
we_read(struct dp_softc *sc, u_int addr, char ANYSPACE *buf, int n)
{
	bcopy(we_win(sc, addr), buf, n);
}

/*
 * Copy the frame in the mbuf chain m to the transmit buffer, padded to
 * Ethernet's minimum with zeros, and free the chain.  Returns the
 * frame's length.
 */
static int
we_put(struct dp_softc *sc, struct mbuf *m)
{
	register struct mbuf *mp;
	register u_int addr = sc->ds_tx << 8;
	int len;

	for (mp = m; mp; mp = mp->m_next) {
		bcopy(mtod(mp, char *), we_win(sc, addr), mp->m_len);
		addr += mp->m_len;
	}
	m_freem(m);
	len = addr - (sc->ds_tx << 8);
	if (len < ETHERMIN + sizeof(struct ether_header)) {
		bzero(we_win(sc, addr),
		    ETHERMIN + sizeof(struct ether_header) - len);
		len = ETHERMIN + sizeof(struct ether_header);
	}
	return (len);
}

/*
 * Turn the window on at mem.  Is the card's memory there?  It must keep
 * what is written, or the window is turned off again.  With empty set,
 * nothing may answer at mem before the window is on: a ROM or another
 * card's memory would not read as all ones.
 */
static int
we_memok(struct dp_softc *sc, long mem, int empty)
{
	static u_int sel[2];		/* 0xC0000 and 0xD0000 */
	register u_short __far *p;
	register u_int i;
	int n = (mem >> 16) & 1;

	if (sel[n] == 0)
		sel[n] = GDTALLOC(mem & ~0xffffL, 0xffff);
	sc->ds_sel = sel[n];
	sc->ds_flags = (u_int)mem >> 8;
	p = (u_short __far *)we_win(sc, 0);
	for (i = 0; empty && i < WE_MEMSIZE / 2; i++)
		if (p[i] != 0xffff)
			return (0);
	outb(we_port(sc) + WE_MSR, MSR_ON | MSR_ADDR(mem));
	for (i = 0; i < WE_MEMSIZE / 2; i++)
		p[i] = i * 7 + 1;
	for (i = 0; i < WE_MEMSIZE / 2; i++)
		if (p[i] != (u_short)(i * 7 + 1)) {
			outb(we_port(sc) + WE_MSR, MSR_ADDR(mem));
			return (0);
		}
	bzero(p, WE_MEMSIZE);
	return (1);
}

/*
 * Make the card request an interrupt, for dp_findirq: have it send a
 * frame to itself inside the controller.  Nothing goes out on the cable.
 * The receiver is in monitor mode, so nothing is put in memory.
 */
static void
we_request(struct dp_softc *sc)
{
	register int port = sc->ds_port;

	outb(port + DP_DCR, DCR_FT1);		/* DCR_LS off: loopback */
	outb(port + DP_IMR, ISR_PTX | ISR_TXE | ISR_PRX | ISR_RXE);
	outb(port + DP_TPSR, sc->ds_tx);
	outb(port + DP_TBCR0, ETHERMIN + sizeof(struct ether_header));
	outb(port + DP_TBCR1, 0);
	outb(port + DP_CR, CR_NODMA | CR_STA);
	outb(port + DP_CR, CR_NODMA | CR_TXP | CR_STA);
	dp_wait(port, 200);			/* the frame takes 58 us */
}

/*
 * Is there a card at port?  Returns the address of its window, or 0.
 * Leaves the card quiet (dp_quiet), with its window on.
 */
static long
weprobe(struct dp_softc *sc, int unit, int port)
{
	register int i, sum;
	long *mp;

	if (PORTBUSY(port, WE_NPORT))
		return (0L);
	for (sum = i = 0; i < 8; i++)
		sum += inb(port + WE_PROM + i);
	if ((sum & 0xff) != 0xff)
		return (0L);
	for (i = 0; i < 6; i++)
		sc->ds_addr[i] = inb(port + WE_PROM + i);
	if ((sc->ds_addr[0] & 1) || (sc->ds_addr[0] | sc->ds_addr[1] |
	    sc->ds_addr[2]) == 0)
		return (0L);
	if ((i = inb(port + WE_TYPE)) != TYPE_WD8003E) {
		printf("we at 0x%x: type 0x%x is not a WD8003E\n", port, i);
		return (0L);
	}
	sc->ds_port = port + WE_DP;

	outb(port + WE_MSR, MSR_RST);
	dp_wait(sc->ds_port, 10);
	outb(port + WE_MSR, 0);
	dp_wait(sc->ds_port, 5000);
	sc->ds_dcr = DCR_SET;
	dp_quiet(sc->ds_port, sc->ds_dcr);
	sc->ds_tx = 0;
	sc->ds_pstart = DP_TXPAGES;
	sc->ds_pstop = WE_MEMSIZE >> 8;

	if (wemem[unit]) {
		if (we_memok(sc, wemem[unit], 0))
			return (wemem[unit]);
		printf("we at 0x%x: no memory at 0x%lx\n", port, wemem[unit]);
		return (0L);
	}
	for (mp = wemems; *mp; mp++)
		if (we_memok(sc, *mp, 1))
			return (*mp);
	printf("we at 0x%x: no memory found\n", port);
	return (0L);
}

/*
 * Find the cards at boot (called from net_sys.c).  Returns how many.
 */
weattach()
{
	register struct dp_softc *sc;
	register int *pp;
	int unit = 0, irq, found;
	long mem;

	for (pp = weport; *pp && unit < NWE; pp++) {
		sc = &we_softc[unit];
		if ((mem = weprobe(sc, unit, *pp)) == 0)
			continue;
		found = 1;
		if ((irq = weirq[unit]) == 0) {
			if ((irq = dp_findirq(sc, we_request)) < 0) {
				found = 0;
				irq = WE_IRQ;
			}
		} else if (irq == 2)
			irq = 9;
		dp_quiet(sc->ds_port, sc->ds_dcr);
		printf("we%d at 0x%x irq %d%s: %s, 8K at 0x%lx\n", unit, *pp,
		    irq, found ? "" : " (not found)",
		    ether_sprintf(sc->ds_addr), mem);
		if (SETIRQ(irq, IPL_IMP, weintr, unit) < 0) {
			printf("we%d: irq %d is taken\n", unit, irq);
			outb(*pp + WE_MSR, 0);
			continue;
		}
		sc->ds_irq = irq;
		sc->ds_read = we_read;
		sc->ds_put = we_put;
		dp_attach(sc, "we", unit, weinit, wewatch);
		PORTCLAIM(*pp, WE_NPORT);
		unit++;
	}
	return (unit);
}

weinit(unit)
	int unit;
{
	dp_init(&we_softc[unit]);
}

weintr(unit)
	int unit;
{
	dp_intr(&we_softc[unit]);
}

wewatch(unit)
	int unit;
{
	dp_watch(&we_softc[unit]);
}
#endif
