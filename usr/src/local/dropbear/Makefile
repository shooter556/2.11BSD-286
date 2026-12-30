#
# The client of Dropbear 2026.95, an SSH implementation by Matt Johnston:
# dbclient, which is ssh here too, and dropbearkey, which makes the keys
# that log in without a password.  config.h, localoptions.h and bsd are
# this port's own.  bsd has the cryptography, in place of Dropbear's
# libtomcrypt and libtommath, and what 2.11BSD's library does not have.
# They are large-model programs, whose calls go too deep for an 8K stack.
#
BINDIR=	/usr/local
MANDIR=	/usr/local/man/cat1
CFLAGS=	-O -ml -I. -Ibsd -DDROPBEAR_CLIENT -DLOCALOPTIONS_H_EXISTS=1
LDFLAGS= -i -ml -stack 12288

BSRCS=	bsd/crypt.c bsd/misc.c bsd/sha512.c bsd/tty.c bsd/x25519.c
BOBJS=	crypt.o misc.o sha512.o x25519.o cc20.o fe.o

# what both programs have
SRCS=	bignum.c buffer.c compat.c crypto_desc.c dbctype.c dbhelpers.c \
	dbmalloc.c dbrandom.c dbutil.c ed25519.c signkey.c
OBJS=	bignum.o buffer.o compat.o crypto_desc.o dbctype.o dbhelpers.o \
	dbmalloc.o dbrandom.o dbutil.o ed25519.o signkey.o

CSRCS=	chachapoly.c circbuffer.c cli-auth.c cli-authinteract.c \
	cli-authpasswd.c cli-authpubkey.c cli-channel.c cli-chansession.c \
	cli-kex.c cli-main.c cli-runopts.c cli-session.c common-algo.c \
	common-channel.c common-kex.c common-runopts.c common-session.c \
	fake-rfc2553.c kex-x25519.c list.c listener.c netio.c packet.c \
	process-packet.c queue.c termcodes.c
COBJS=	chachapoly.o circbuffer.o cli-auth.o cli-authinteract.o \
	cli-authpasswd.o cli-authpubkey.o cli-channel.o cli-chansession.o \
	cli-kex.o cli-main.o cli-runopts.o cli-session.o common-algo.o \
	common-channel.o common-kex.o common-runopts.o common-session.o \
	fake-rfc2553.o kex-x25519.o list.o listener.o netio.o packet.o \
	process-packet.o queue.o termcodes.o tty.o

KSRCS=	dropbearkey.c gened25519.c gensignkey.c
KOBJS=	dropbearkey.o gened25519.o gensignkey.o

MAN=	dbclient.0 dropbearkey.0

all:	dbclient dropbearkey ${MAN}

dbclient: ${COBJS} ${OBJS} ${BOBJS}
	${CC} ${LDFLAGS} -o $@ ${COBJS} ${OBJS} ${BOBJS}

dropbearkey: ${KOBJS} ${OBJS} ${BOBJS}
	${CC} ${LDFLAGS} -o $@ ${KOBJS} ${OBJS} ${BOBJS}

${COBJS} ${KOBJS} ${OBJS}: config.h localoptions.h includes.h options.h \
	sysoptions.h bsd/bsd.h bsd/tomcrypt.h bsd/tommath.h

crypt.o: bsd/crypt.c bsd/tomcrypt.h bsd/tommath.h bsd/sha512.h
	${CC} ${CFLAGS} -c bsd/crypt.c

misc.o: bsd/misc.c bsd/random.h
	${CC} ${CFLAGS} -c bsd/misc.c

sha512.o: bsd/sha512.c bsd/sha512.h
	${CC} ${CFLAGS} -c bsd/sha512.c

tty.o: bsd/tty.c bsd/termios.h
	${CC} ${CFLAGS} -c bsd/tty.c

x25519.o: bsd/x25519.c bsd/comb.h bsd/sha512.h
	${CC} ${CFLAGS} -c bsd/x25519.c

# ChaCha20's block and Poly1305's multiplication, and the curve's field
cc20.o: bsd/cc20.s
	${CC} -ml -c bsd/cc20.s

fe.o: bsd/fe.s
	${CC} -ml -c bsd/fe.s

install: dbclient dropbearkey ${MAN}
	install -c -s -m 755 dbclient ${BINDIR}
	install -c -s -m 755 dropbearkey ${BINDIR}
	rm -f ${BINDIR}/ssh ${MANDIR}/ssh.0
	ln ${BINDIR}/dbclient ${BINDIR}/ssh
	install -c -m 444 -o root -g staff ${MAN} ${MANDIR}
	ln ${MANDIR}/dbclient.0 ${MANDIR}/ssh.0

dbclient.0: dbclient.1
	/usr/man/manroff dbclient.1 > dbclient.0

dropbearkey.0: dropbearkey.1
	/usr/man/manroff dropbearkey.1 > dropbearkey.0

clean:
	rm -f a.out core *.o ${MAN} dbclient dropbearkey

depend:
	mkdep ${CFLAGS} ${SRCS} ${CSRCS} ${KSRCS} ${BSRCS}
