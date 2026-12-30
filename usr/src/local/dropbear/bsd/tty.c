/*
 * tcgetattr and tcsetattr over 2.11BSD's sgttyb.  The client only makes the
 * terminal raw and puts back what it read, so without ICANON this sets RAW,
 * and with it, the modes that were read.
 */
#include <sys/types.h>
#include <sys/ioctl.h>
#define SG_ECHO 0x8
#include "termios.h"

int
tcgetattr(int fd, struct termios *t)
{
	struct tchars tc;
	struct ltchars lt;

	if (ioctl(fd, TIOCGETP, (char *)&t->c_sg) < 0 ||
	    ioctl(fd, TIOCGETC, (char *)&tc) < 0 ||
	    ioctl(fd, TIOCGLTC, (char *)&lt) < 0)
		return (-1);
	t->c_iflag = ICRNL | IXON;
	t->c_oflag = OPOST | ONLCR;
	t->c_cflag = CS8;
	t->c_lflag = ISIG | ICANON | ECHOE | ECHOK | IEXTEN;
	if (t->c_sg.sg_flags & SG_ECHO)
		t->c_lflag |= ECHO;
	t->c_cc[VINTR] = tc.t_intrc;
	t->c_cc[VQUIT] = tc.t_quitc;
	t->c_cc[VERASE] = t->c_sg.sg_erase;
	t->c_cc[VKILL] = t->c_sg.sg_kill;
	t->c_cc[VEOF] = tc.t_eofc;
	t->c_cc[VEOL] = tc.t_brkc;
	t->c_cc[VSTART] = tc.t_startc;
	t->c_cc[VSTOP] = tc.t_stopc;
	t->c_cc[VSUSP] = lt.t_suspc;
	t->c_cc[VDSUSP] = lt.t_dsuspc;
	t->c_cc[VREPRINT] = lt.t_rprntc;
	t->c_cc[VFLUSH] = lt.t_flushc;
	t->c_cc[VWERASE] = lt.t_werasc;
	t->c_cc[VLNEXT] = lt.t_lnextc;
	t->c_cc[VMIN] = 1;
	t->c_cc[VTIME] = 0;
	return (0);
}

int
tcsetattr(int fd, int how, const struct termios *t)
{
	struct sgttyb sg;

	sg = t->c_sg;
	if ((t->c_lflag & ICANON) == 0) {
		sg.sg_flags |= RAW;
		sg.sg_flags &= ~SG_ECHO;
	}
	return (ioctl(fd, how == TCSAFLUSH ? TIOCSETP : TIOCSETN, (char *)&sg));
}
