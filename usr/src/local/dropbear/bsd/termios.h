/* POSIX terminal modes, as much of them as Dropbear uses (tty.c, pty.c). */
#ifndef BSD_TERMIOS_H
#define BSD_TERMIOS_H
#include <sys/ioctl.h>
typedef unsigned int tcflag_t;
typedef unsigned char cc_t;
#define VINTR 0
#define VQUIT 1
#define VERASE 2
#define VKILL 3
#define VEOF 4
#define VEOL 5
#define VSTART 6
#define VSTOP 7
#define VSUSP 8
#define VMIN 9
#define VTIME 10
#define VDSUSP 11
#define VREPRINT 12
#define VFLUSH 13
#define VWERASE 14
#define VLNEXT 15
#define NCCS 16
#define IGNPAR 0x0001
#define PARMRK 0x0002
#define INPCK 0x0004
#define ISTRIP 0x0010
#define INLCR 0x0020
#define IGNCR 0x0040
#define ICRNL 0x0080
#define IXON 0x0100
#define IXANY 0x0200
#define IXOFF 0x0400
#define ISIG 0x0001
#define ICANON 0x0002
#undef ECHO
#define ECHO 0x0008
#define ECHOE 0x0010
#define ECHOK 0x0020
#define ECHONL 0x0040
#undef NOFLSH
#define NOFLSH 0x0080
#undef TOSTOP
#define TOSTOP 0x0100
#define IEXTEN 0x0200
#define OPOST 0x0001
#define ONLCR 0x0002
#define CS7 0x0020
#define CS8 0x0030
#define PARENB 0x0100
#define PARODD 0x0200
#define TCSANOW 0
#define TCSADRAIN 1
#define TCSAFLUSH 2
struct termios {
	tcflag_t c_iflag, c_oflag, c_cflag, c_lflag;
	cc_t c_cc[NCCS];
	struct sgttyb c_sg;	/* the modes that were read */
};
int tcgetattr(int, struct termios *);
int tcsetattr(int, int, const struct termios *);
#endif
