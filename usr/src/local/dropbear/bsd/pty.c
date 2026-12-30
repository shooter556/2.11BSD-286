/*
 * The server's pseudo-terminals and login records, in place of Dropbear's
 * sshpty.c and loginrec.c.  They are done as rlogind, telnetd and login do
 * them here.
 */
#include "includes.h"
#include <utmp.h>
#include <lastlog.h>
#include "dbutil.h"
#include "sshpty.h"
#include "loginrec.h"

#define SG_ECHO	0x8	/* termios.h has another ECHO */

void login(struct utmp *);
int logout(const char *);
int logwtmp(const char *, const char *, const char *);
int vhangup(void);

int
pty_allocate(int *ptyfd, int *ttyfd, char *name, int len)
{
	char pty[sizeof("/dev/ptyXX")];
	struct stat st;
	struct sgttyb sg;
	int c, i, disc = NTTYDISC;

	for (c = 'p'; c <= 's'; c++) {
		snprintf(pty, sizeof(pty), "/dev/pty%c0", c);
		if (stat(pty, &st) < 0)
			break;
		for (i = 0; i < 16; i++) {
			pty[sizeof(pty) - 2] = "0123456789abcdef"[i];
			if ((*ptyfd = open(pty, O_RDWR, 0)) < 0)
				continue;
			strlcpy(name, pty, len);
			name[sizeof("/dev/") - 1] = 't';
			if ((*ttyfd = open(name, O_RDWR, 0)) < 0) {
				close(*ptyfd);
				continue;
			}
			/* control characters and modes for a client that sends none */
			ioctl(*ttyfd, TIOCSETD, (char *)&disc);
			ioctl(*ttyfd, TIOCGETP, (char *)&sg);
			sg.sg_erase = 0177;
			sg.sg_kill = 'U' & 037;
			sg.sg_flags = SG_ECHO | CRMOD | ANYP;
			ioctl(*ttyfd, TIOCSETN, (char *)&sg);
			return (1);
		}
	}
	dropbear_log(LOG_WARNING, "No pseudo-terminal is free");
	return (0);
}

/* what the client says of its terminal, as sgttyb and its companions */
int
pty_setmodes(int fd, const struct termios *t)
{
	struct sgttyb sg;
	struct tchars tc;
	struct ltchars lt;
	int local;

	sg = t->c_sg;
	sg.sg_flags = ANYP;
	if (t->c_lflag & ECHO)
		sg.sg_flags |= SG_ECHO;
	if ((t->c_iflag & ICRNL) || (t->c_oflag & ONLCR))
		sg.sg_flags |= CRMOD;
	if ((t->c_lflag & ICANON) == 0)
		sg.sg_flags |= t->c_lflag & ISIG ? CBREAK : RAW;
	sg.sg_erase = t->c_cc[VERASE];
	sg.sg_kill = t->c_cc[VKILL];
	tc.t_intrc = t->c_cc[VINTR];
	tc.t_quitc = t->c_cc[VQUIT];
	tc.t_startc = t->c_cc[VSTART];
	tc.t_stopc = t->c_cc[VSTOP];
	tc.t_eofc = t->c_cc[VEOF];
	tc.t_brkc = t->c_cc[VEOL];
	lt.t_suspc = t->c_cc[VSUSP];
	lt.t_dsuspc = t->c_cc[VDSUSP];
	lt.t_rprntc = t->c_cc[VREPRINT];
	lt.t_flushc = t->c_cc[VFLUSH];
	lt.t_werasc = t->c_cc[VWERASE];
	lt.t_lnextc = t->c_cc[VLNEXT];
	local = LCTLECH;
	if (t->c_lflag & ECHOE)
		local |= LCRTBS | LCRTERA | LCRTKIL;
	if ((t->c_iflag & ISTRIP) == 0)
		local |= LPASS8;
	if (ioctl(fd, TIOCSETN, (char *)&sg) < 0 ||
	    ioctl(fd, TIOCSETC, (char *)&tc) < 0 ||
	    ioctl(fd, TIOCSLTC, (char *)&lt) < 0)
		return (-1);
	return (ioctl(fd, TIOCLSET, (char *)&local));
}

void
pty_release(const char *name)
{
	chown(name, 0, 0);
	chmod(name, 0666);
}

/*
 * Make the terminal this process's own.  A process with no process group
 * gets the first terminal that it opens.  vhangup then takes the terminal
 * from any process that still has it open from an earlier login, which
 * includes this one, so it is opened again.
 */
void
pty_make_controlling_tty(int *ttyfd, const char *name)
{
	int fd;

	if ((fd = open(_PATH_TTY, O_RDWR, 0)) >= 0) {
		ioctl(fd, TIOCNOTTY, (char *)0);
		close(fd);
	}
	setpgrp(0, 0);
	if ((fd = open(name, O_RDWR, 0)) < 0)
		dropbear_exit("%s: %s", name, strerror(errno));
	signal(SIGHUP, SIG_IGN);
	vhangup();
	signal(SIGHUP, SIG_DFL);
	close(*ttyfd);
	if ((*ttyfd = open(name, O_RDWR, 0)) < 0)
		dropbear_exit("%s: %s", name, strerror(errno));
	close(fd);
	/* as login does: a shell without job control must not stop at ^Z */
	signal(SIGTSTP, SIG_IGN);
}

void
pty_change_window_size(int fd, int row, int col, int xpixel, int ypixel)
{
	struct winsize w;

	w.ws_row = row;
	w.ws_col = col;
	w.ws_xpixel = xpixel;
	w.ws_ypixel = ypixel;
	ioctl(fd, TIOCSWINSZ, (char *)&w);
}

void
pty_setowner(struct passwd *pw, const char *name)
{
	struct group *gr;
	int uid = pw->pw_uid, gid = pw->pw_gid;

	if ((gr = getgrnam("tty")) != NULL)
		gid = gr->gr_gid;
	if (chown(name, uid, gid) < 0 || chmod(name, 0620) < 0)
		dropbear_exit("%s: %s", name, strerror(errno));
}

struct logininfo *
login_alloc_entry(int pid, const char *user, const char *host, const char *line)
{
	struct logininfo *li;

	li = m_malloc(sizeof(*li));
	li->pid = pid;
	strlcpy(li->username, user, sizeof(li->username));
	strlcpy(li->hostname, host, sizeof(li->hostname));
	if (strncmp(line, "/dev/", 5) == 0)
		line += 5;
	strlcpy(li->line, line, sizeof(li->line));
	return (li);
}

void
login_free_entry(struct logininfo *li)
{
	m_free(li);
}

/* standard input must be the terminal: login finds its place in utmp by it */
void
login_login(struct logininfo *li)
{
	struct utmp ut;
	struct lastlog ll;
	struct passwd *pw;
	int fd;

	memset(&ut, 0, sizeof(ut));
	time(&ut.ut_time);
	strncpy(ut.ut_line, li->line, sizeof(ut.ut_line));
	strncpy(ut.ut_name, li->username, sizeof(ut.ut_name));
	strncpy(ut.ut_host, li->hostname, sizeof(ut.ut_host));
	login(&ut);

	if ((pw = getpwnam(li->username)) == NULL ||
	    (fd = open(_PATH_LASTLOG, O_WRONLY, 0)) < 0)
		return;
	memset(&ll, 0, sizeof(ll));
	ll.ll_time = ut.ut_time;
	strncpy(ll.ll_line, li->line, sizeof(ll.ll_line));
	strncpy(ll.ll_host, li->hostname, sizeof(ll.ll_host));
	lseek(fd, (off_t)(unsigned)pw->pw_uid * sizeof(ll), 0);
	write(fd, (char *)&ll, sizeof(ll));
	close(fd);
}

void
login_logout(struct logininfo *li)
{
	if (logout(li->line))
		logwtmp(li->line, "", "");
}
