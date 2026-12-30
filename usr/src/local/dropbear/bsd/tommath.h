/* Dropbear keeps the shared secret in an mp_int.  That is the only
 * number here: at most 32 bytes, the high byte first. */
typedef struct { int used; unsigned char b[32]; } mp_int;
typedef int mp_err;
#define MP_OKAY 0
#define MP_VAL (-3)
#define mp_isneg(a) 0
#define mp_iszero(a) ((a)->used == 0)
int mp_init(mp_int *a);
void mp_clear(mp_int *a);
void mp_zero(mp_int *a);
int mp_from_ubin(mp_int *a, const unsigned char *b, size_t n);
int mp_to_ubin(const mp_int *a, unsigned char *b, size_t max, size_t *n);
int mp_count_bits(const mp_int *a);
