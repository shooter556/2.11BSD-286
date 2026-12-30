/* getrandom over /dev/random (misc.c) */
#define GRND_NONBLOCK 1
int getrandom(void *, size_t, unsigned);
