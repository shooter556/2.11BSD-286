#
# Dropbear 2026.95, an SSH implementation by Matt Johnston: the client,
# dbclient, which is ssh here too, the server, dropbear, and dropbearkey,
# which makes the keys that log in without a password.  config.h,
# localoptions.h and bsd are this port's own.  bsd has the cryptography,
# in place of Dropbear's libtomcrypt and libtommath, the server's
# pseudo-terminals, and what 2.11BSD's library does not have.
# They are large-model programs, whose calls go too deep for an 8K stack.
#
BINDIR=	/usr/local
MANDIR=	/usr/local/man
CFLAGS=	-O -ml -I. -Ibsd -DDROPBEAR_CLIENT -DDROPBEAR_SERVER -DLOCALOPTIONS_H_EXISTS=1
LDFLAGS= -i -ml -stack 12288

BSRCS=	bsd/crypt.c bsd/misc.c bsd/pty.c bsd/sha512.c bsd/tty.c bsd/x25519.c
BOBJS=	crypt.o misc.o sha512.o x25519.o cc20.o fe.o

# what all the programs have
SRCS=	bignum.c buffer.c compat.c crypto_desc.c dbctype.c dbhelpers.c \
	dbmalloc.c dbrandom.c dbutil.c ed25519.c signkey.c
OBJS=	bignum.o buffer.o compat.o crypto_desc.o dbctype.o dbhelpers.o \
	dbmalloc.o dbrandom.o dbutil.o ed25519.o signkey.o

# what the client and the server have
NSRCS=	chachapoly.c circbuffer.c common-algo.c common-channel.c \
	common-kex.c common-runopts.c common-session.c fake-rfc2553.c \
	kex-x25519.c list.c listener.c netio.c packet.c process-packet.c \
	queue.c termcodes.c
NOBJS=	chachapoly.o circbuffer.o common-algo.o common-channel.o \
	common-kex.o common-runopts.o common-session.o fake-rfc2553.o \
	kex-x25519.o list.o listener.o netio.o packet.o process-packet.o \
	queue.o termcodes.o tty.o

CSRCS=	cli-auth.c cli-authinteract.c cli-authpasswd.c cli-authpubkey.c \
	cli-channel.c cli-chansession.c cli-kex.c cli-main.c \
	cli-runopts.c cli-session.c
COBJS=	cli-auth.o cli-authinteract.o cli-authpasswd.o cli-authpubkey.o \
	cli-channel.o cli-chansession.o cli-kex.o cli-main.o \
	cli-runopts.o cli-session.o

SSRCS=	common-chansession.c svr-auth.c svr-authpasswd.c \
	svr-authpubkey.c svr-authpubkeyoptions.c svr-chansession.c \
	svr-kex.c svr-main.c svr-runopts.c svr-service.c svr-session.c \
	svr-forward.c
SOBJS=	common-chansession.o svr-auth.o svr-authpasswd.o \
	svr-authpubkey.o svr-authpubkeyoptions.o svr-chansession.o \
	svr-kex.o svr-main.o svr-runopts.o svr-service.o svr-session.o \
	svr-forward.o pty.o

# what makes a key, which the server can do too
GSRCS=	gened25519.c gensignkey.c
GOBJS=	gened25519.o gensignkey.o

MAN=	dbclient.0 dropbear.0 dropbearkey.0

all:	dbclient dropbear dropbearkey ${MAN}

dbclient: ${COBJS} ${NOBJS} ${OBJS} ${BOBJS}
	${CC} ${LDFLAGS} -o $@ ${COBJS} ${NOBJS} ${OBJS} ${BOBJS}

dropbear: ${SOBJS} ${GOBJS} ${NOBJS} ${OBJS} ${BOBJS}
	${CC} ${LDFLAGS} -o $@ ${SOBJS} ${GOBJS} ${NOBJS} ${OBJS} ${BOBJS} -lutil

dropbearkey: dropbearkey.o ${GOBJS} ${OBJS} ${BOBJS}
	${CC} ${LDFLAGS} -o $@ dropbearkey.o ${GOBJS} ${OBJS} ${BOBJS}

dropbearkey.o ${COBJS} ${SOBJS} ${GOBJS} ${NOBJS} ${OBJS}: config.h \
	localoptions.h includes.h options.h sysoptions.h bsd/bsd.h \
	bsd/tomcrypt.h bsd/tommath.h

crypt.o: bsd/crypt.c bsd/tomcrypt.h bsd/tommath.h bsd/sha512.h
	${CC} ${CFLAGS} -c bsd/crypt.c

misc.o: bsd/misc.c bsd/random.h
	${CC} ${CFLAGS} -c bsd/misc.c

pty.o: bsd/pty.c bsd/termios.h loginrec.h sshpty.h
	${CC} ${CFLAGS} -c bsd/pty.c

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

install: dbclient dropbear dropbearkey ${MAN}
	install -c -s -m 755 dbclient ${BINDIR}
	install -c -s -m 755 dropbear ${BINDIR}
	install -c -s -m 755 dropbearkey ${BINDIR}
	rm -f ${BINDIR}/ssh ${MANDIR}/cat1/ssh.0
	ln ${BINDIR}/dbclient ${BINDIR}/ssh
	install -c -m 444 -o root -g staff dbclient.0 dropbearkey.0 \
	    ${MANDIR}/cat1
	ln ${MANDIR}/cat1/dbclient.0 ${MANDIR}/cat1/ssh.0
	install -c -m 444 -o root -g staff dropbear.0 ${MANDIR}/cat8

dbclient.0: dbclient.1
	/usr/man/manroff dbclient.1 > dbclient.0

dropbear.0: dropbear.8
	/usr/man/manroff dropbear.8 > dropbear.0

dropbearkey.0: dropbearkey.1
	/usr/man/manroff dropbearkey.1 > dropbearkey.0

clean:
	rm -f a.out core *.o ${MAN} dbclient dropbear dropbearkey

depend:
	mkdep ${CFLAGS} ${SRCS} ${NSRCS} ${CSRCS} ${SSRCS} ${GSRCS} \
	    dropbearkey.c ${BSRCS}
