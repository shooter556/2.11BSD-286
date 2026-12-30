/* The part of libtomcrypt's interface that Dropbear uses here (crypt.c). */
#define CRYPT_OK 0
#define CRYPT_ERROR 1
#define CRYPT_NOP 2
#define LTC_ENCRYPT 0
#define LTC_DECRYPT 1
#define MAXBLOCKSIZE 128
typedef struct { uint32_t h[8]; uint32_t len; unsigned char buf[64]; } sha256_state;
typedef struct { uint32_t h[16]; uint32_t len; unsigned char buf[128]; } sha512_state;
typedef union { sha256_state sha256; sha512_state sha512; } hash_state;
struct ltc_hash_descriptor {
	const char *name;
	unsigned long hashsize, blocksize;
	int (*init)(hash_state *);
	int (*process)(hash_state *, const unsigned char *, unsigned long);
	int (*done)(hash_state *, unsigned char *);
};
extern const struct ltc_hash_descriptor sha256_desc, sha512_desc;
struct ltc_cipher_descriptor { const char *name; };
extern struct ltc_hash_descriptor hash_descriptor[];
int register_hash(const struct ltc_hash_descriptor *);
int register_cipher(const struct ltc_cipher_descriptor *);
int find_hash(const char *);
int find_cipher(const char *);
int sha256_init(hash_state *);
int sha256_process(hash_state *, const unsigned char *, unsigned long);
int sha256_done(hash_state *, unsigned char *);
int sha512_init(hash_state *);
int sha512_process(hash_state *, const unsigned char *, unsigned long);
int sha512_done(hash_state *, unsigned char *);
typedef struct { hash_state md; int hash; unsigned char key[128]; } hmac_state;
int hmac_init(hmac_state *, int, const unsigned char *, unsigned long);
int hmac_process(hmac_state *, const unsigned char *, unsigned long);
int hmac_done(hmac_state *, unsigned char *, unsigned long *);
typedef struct { uint32_t in[16]; unsigned char ks[64]; unsigned left; } chacha_state;
int chacha_setup(chacha_state *, const unsigned char *, unsigned long, int);
int chacha_ivctr64(chacha_state *, const unsigned char *, unsigned long, uint32_t);
int chacha_crypt(chacha_state *, const unsigned char *, unsigned long, unsigned char *);
int chacha_keystream(chacha_state *, unsigned char *, unsigned long);
typedef struct { uint16_t h[9], r[8]; unsigned char pad[16], buf[16]; unsigned left; } poly1305_state;
int poly1305_init(poly1305_state *, const unsigned char *, unsigned long);
int poly1305_process(poly1305_state *, const unsigned char *, unsigned long);
int poly1305_done(poly1305_state *, unsigned char *, unsigned long *);
int base64_encode(const unsigned char *, unsigned long, unsigned char *, unsigned long *);
int base64_decode(const unsigned char *, unsigned long, unsigned char *, unsigned long *);
#define STORE32H(x, y) do { uint32_t v_ = (x); (y)[0] = v_ >> 24; (y)[1] = v_ >> 16; (y)[2] = v_ >> 8; (y)[3] = v_; } while (0)
#define LOAD32H(x, y) ((x) = (uint32_t)(y)[0] << 24 | (uint32_t)(y)[1] << 16 | (uint32_t)(y)[2] << 8 | (y)[3])
