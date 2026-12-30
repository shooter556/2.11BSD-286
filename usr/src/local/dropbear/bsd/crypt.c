/*
 * The part of libtomcrypt and libtommath that Dropbear uses here
 * (tomcrypt.h, tommath.h): SHA-256, SHA-512, HMAC, ChaCha20, Poly1305,
 * base64, and a number that is only kept.  An int has 16 bits.
 */
#include <sys/types.h>
#include <stdint.h>
#include <string.h>
#include "tomcrypt.h"
#include "tommath.h"
#include "sha512.h"

#define ROR(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define LD32(p) ((uint32_t)(p)[0] | (uint32_t)(p)[1] << 8 | \
	(uint32_t)(p)[2] << 16 | (uint32_t)(p)[3] << 24)

void cc20_asm(uint32_t *, const uint32_t *);
void poly_asm(uint16_t *, const uint16_t *);

static const uint32_t K[64] = {
	0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
	0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
	0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
	0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
	0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
	0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
	0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
	0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
	0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
	0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
	0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
	0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
	0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
	0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
	0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
	0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL,
};

static void
s256_block(uint32_t *s, const unsigned char *p)
{
	uint32_t w[64], v[8], t, u;
	int i;

	for (i = 0; i < 16; i++, p += 4)
		w[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
		    (uint32_t)p[2] << 8 | p[3];
	for (; i < 64; i++) {
		t = w[i - 2];
		u = w[i - 15];
		w[i] = (ROR(t, 17) ^ ROR(t, 19) ^ t >> 10) + w[i - 7] +
		    (ROR(u, 7) ^ ROR(u, 18) ^ u >> 3) + w[i - 16];
	}
	memcpy(v, s, 32);
	for (i = 0; i < 64; i++) {
		t = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) +
		    ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
		u = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) +
		    ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
		v[7] = v[6], v[6] = v[5], v[5] = v[4], v[4] = v[3] + t;
		v[3] = v[2], v[2] = v[1], v[1] = v[0], v[0] = t + u;
	}
	for (i = 0; i < 8; i++)
		s[i] += v[i];
}

int
sha256_init(hash_state *md)
{
	static const uint32_t iv[8] = {
	0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL,
	0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL,
	};

	memcpy(md->sha256.h, iv, 32);
	md->sha256.len = 0;
	return (CRYPT_OK);
}

int
sha256_process(hash_state *md, const unsigned char *p, unsigned long len)
{
	sha256_state *c = &md->sha256;
	unsigned n = (unsigned)len, used = (unsigned)c->len & 63, k;

	c->len += n;
	while (n) {
		k = 64 - used < n ? 64 - used : n;
		memcpy(c->buf + used, p, k);
		p += k;
		n -= k;
		used += k;
		if (used == 64) {
			s256_block(c->h, c->buf);
			used = 0;
		}
	}
	return (CRYPT_OK);
}

int
sha256_done(hash_state *md, unsigned char *out)
{
	sha256_state *c = &md->sha256;
	unsigned char pad[72];
	uint32_t bits = c->len << 3;
	unsigned n = 64 - ((unsigned)(c->len + 8) & 63);
	int i;

	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;
	for (i = 0; i < 4; i++)
		pad[n + 4 + i] = (unsigned char)(bits >> (24 - 8 * i));
	pad[n + 3] = (unsigned char)(c->len >> 29);
	sha256_process(md, pad, (unsigned long)(n + 8));
	for (i = 0; i < 32; i++)
		out[i] = (unsigned char)(c->h[i / 4] >> (24 - 8 * (i % 4)));
	memset(md, 0, sizeof(*c));
	return (CRYPT_OK);
}

int
sha512_init(hash_state *md)
{
	s512_init((s512_ctx *)&md->sha512);
	return (CRYPT_OK);
}

int
sha512_process(hash_state *md, const unsigned char *p, unsigned long len)
{
	s512_update((s512_ctx *)&md->sha512, p, (size_t)len);
	return (CRYPT_OK);
}

int
sha512_done(hash_state *md, unsigned char *out)
{
	s512_final((s512_ctx *)&md->sha512, out);
	memset(md, 0, sizeof(*md));
	return (CRYPT_OK);
}

const struct ltc_hash_descriptor sha256_desc = {
	"sha256", 32L, 64L, sha256_init, sha256_process, sha256_done
};
const struct ltc_hash_descriptor sha512_desc = {
	"sha512", 64L, 128L, sha512_init, sha512_process, sha512_done
};

/* ltc copies what is registered here */
struct ltc_hash_descriptor hash_descriptor[2];
static int nhash;

int
register_hash(const struct ltc_hash_descriptor *h)
{
	int i = find_hash(h->name);

	if (i >= 0)
		return (i);
	if (nhash == 2)
		return (-1);
	hash_descriptor[nhash] = *h;
	return (nhash++);
}

int
find_hash(const char *name)
{
	int i;

	for (i = 0; i < nhash; i++)
		if (strcmp(hash_descriptor[i].name, name) == 0)
			return (i);
	return (-1);
}

int
register_cipher(const struct ltc_cipher_descriptor *c)
{
	return (-1);
}

int
find_cipher(const char *name)
{
	return (-1);
}

/* the key is kept padded to a block */
int
hmac_init(hmac_state *s, int hash, const unsigned char *key, unsigned long len)
{
	const struct ltc_hash_descriptor *d = &hash_descriptor[hash];
	unsigned char b[128];
	unsigned i, n = (unsigned)d->blocksize;

	memset(s->key, 0, sizeof(s->key));
	s->hash = hash;
	if (len > n) {
		(*d->init)(&s->md);
		(*d->process)(&s->md, key, len);
		(*d->done)(&s->md, s->key);
	} else
		memcpy(s->key, key, (size_t)len);
	for (i = 0; i < n; i++)
		b[i] = s->key[i] ^ 0x36;
	(*d->init)(&s->md);
	(*d->process)(&s->md, b, (unsigned long)n);
	memset(b, 0, sizeof(b));
	return (CRYPT_OK);
}

int
hmac_process(hmac_state *s, const unsigned char *p, unsigned long len)
{
	return ((*hash_descriptor[s->hash].process)(&s->md, p, len));
}

int
hmac_done(hmac_state *s, unsigned char *out, unsigned long *outlen)
{
	const struct ltc_hash_descriptor *d = &hash_descriptor[s->hash];
	unsigned char b[128], h[64];
	unsigned i, n = (unsigned)d->blocksize;

	(*d->done)(&s->md, h);
	for (i = 0; i < n; i++)
		b[i] = s->key[i] ^ 0x5c;
	(*d->init)(&s->md);
	(*d->process)(&s->md, b, (unsigned long)n);
	(*d->process)(&s->md, h, d->hashsize);
	(*d->done)(&s->md, h);
	if (*outlen > d->hashsize)
		*outlen = d->hashsize;
	memcpy(out, h, (size_t)*outlen);
	memset(b, 0, sizeof(b));
	memset(s, 0, sizeof(*s));
	return (CRYPT_OK);
}

int
chacha_setup(chacha_state *s, const unsigned char *key, unsigned long len, int rounds)
{
	int i;

	if (len != 32 || rounds != 20)
		return (CRYPT_ERROR);
	s->in[0] = 0x61707865UL;
	s->in[1] = 0x3320646eUL;
	s->in[2] = 0x79622d32UL;
	s->in[3] = 0x6b206574UL;
	for (i = 0; i < 8; i++)
		s->in[4 + i] = LD32(key + 4 * i);
	s->left = 0;
	return (CRYPT_OK);
}

int
chacha_ivctr64(chacha_state *s, const unsigned char *iv, unsigned long len, uint32_t ctr)
{
	if (len != 8)
		return (CRYPT_ERROR);
	s->in[12] = ctr;
	s->in[13] = 0;
	s->in[14] = LD32(iv);
	s->in[15] = LD32(iv + 4);
	s->left = 0;
	return (CRYPT_OK);
}

int
chacha_crypt(chacha_state *s, const unsigned char *in, unsigned long len, unsigned char *out)
{
	uint32_t x[16];
	register const unsigned char *k;
	unsigned n = (unsigned)len, c, i;

	while (n) {
		if (s->left == 0) {
			cc20_asm(x, s->in);
			memcpy(s->ks, x, 64);	/* the 286 has the low byte first */
			s->in[12]++;
			s->left = 64;
		}
		c = n < s->left ? n : s->left;
		k = s->ks + 64 - s->left;
		for (i = 0; i < c; i++)
			*out++ = *in++ ^ *k++;
		s->left -= c;
		n -= c;
	}
	return (CRYPT_OK);
}

int
chacha_keystream(chacha_state *s, unsigned char *out, unsigned long len)
{
	memset(out, 0, (size_t)len);
	return (chacha_crypt(s, out, len, out));
}

int
poly1305_init(poly1305_state *s, const unsigned char *key, unsigned long len)
{
	if (len != 32)
		return (CRYPT_ERROR);
	memset(s->h, 0, sizeof(s->h));
	memcpy(s->r, key, 16);
	s->r[1] &= 0x0fff;
	s->r[2] &= 0xfffc;
	s->r[3] &= 0x0fff;
	s->r[4] &= 0xfffc;
	s->r[5] &= 0x0fff;
	s->r[6] &= 0xfffc;
	s->r[7] &= 0x0fff;
	memcpy(s->pad, key + 16, 16);
	s->left = 0;
	return (CRYPT_OK);
}

static void
poly_block(poly1305_state *s, const unsigned char *p, unsigned top)
{
	uint16_t m[9];
	uint32_t c = 0;
	int i;

	memcpy(m, p, 16);
	m[8] = top;
	for (i = 0; i < 9; i++) {
		c += (uint32_t)s->h[i] + m[i];
		s->h[i] = (uint16_t)c;
		c >>= 16;
	}
	poly_asm(s->h, s->r);
}

int
poly1305_process(poly1305_state *s, const unsigned char *p, unsigned long len)
{
	unsigned n = (unsigned)len, c;

	while (n) {
		if (s->left == 0 && n >= 16) {
			poly_block(s, p, 1);
			p += 16;
			n -= 16;
			continue;
		}
		c = 16 - s->left < n ? 16 - s->left : n;
		memcpy(s->buf + s->left, p, c);
		s->left += c;
		p += c;
		n -= c;
		if (s->left == 16) {
			poly_block(s, s->buf, 1);
			s->left = 0;
		}
	}
	return (CRYPT_OK);
}

int
poly1305_done(poly1305_state *s, unsigned char *out, unsigned long *outlen)
{
	uint16_t g[9], m, pad[8];
	uint32_t c;
	int i, k;

	if (*outlen < 16)
		return (CRYPT_ERROR);
	if (s->left) {
		s->buf[s->left++] = 1;
		while (s->left < 16)
			s->buf[s->left++] = 0;
		poly_block(s, s->buf, 0);
	}
	for (k = 0; k < 2; k++) {
		c = 5 * (uint32_t)(s->h[8] >> 2);
		s->h[8] &= 3;
		for (i = 0; i < 9; i++) {
			c += s->h[i];
			s->h[i] = (uint16_t)c;
			c >>= 16;
		}
	}
	c = 5;				/* less p, if it is p or more */
	for (i = 0; i < 9; i++) {
		c += s->h[i];
		g[i] = (uint16_t)c;
		c >>= 16;
	}
	m = -(g[8] >> 2 & 1);
	memcpy(pad, s->pad, 16);
	c = 0;
	for (i = 0; i < 8; i++) {
		c += (uint32_t)((s->h[i] & ~m) | (g[i] & m)) + pad[i];
		g[i] = (uint16_t)c;
		c >>= 16;
	}
	memcpy(out, g, 16);
	*outlen = 16;
	memset(s, 0, sizeof(*s));
	return (CRYPT_OK);
}

static const char b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int
base64_encode(const unsigned char *in, unsigned long len, unsigned char *out,
	unsigned long *outlen)
{
	unsigned n = (unsigned)len, i;
	uint32_t v;
	unsigned char *o = out;

	if (*outlen < 4 * ((len + 2) / 3) + 1)
		return (CRYPT_ERROR);
	for (; n; in += i, n -= i) {
		i = n < 3 ? n : 3;
		v = (uint32_t)in[0] << 16;
		if (i > 1)
			v |= (uint32_t)in[1] << 8;
		if (i > 2)
			v |= in[2];
		*o++ = b64[(int)(v >> 18) & 63];
		*o++ = b64[(int)(v >> 12) & 63];
		*o++ = i > 1 ? b64[(int)(v >> 6) & 63] : '=';
		*o++ = i > 2 ? b64[(int)v & 63] : '=';
	}
	*o = 0;
	*outlen = o - out;
	return (CRYPT_OK);
}

/* as ltc's: what is not base64 is passed over, up to the padding */
int
base64_decode(const unsigned char *in, unsigned long len, unsigned char *out,
	unsigned long *outlen)
{
	unsigned n = (unsigned)len, k = 0, got = 0;
	uint32_t v = 0;
	const char *p;

	for (; n && *in != '='; n--, in++) {
		if (*in == 0 || (p = strchr(b64, *in)) == 0)
			continue;
		v = v << 6 | (unsigned)(p - b64);
		if (++k == 4) {
			if (got + 3 > *outlen)
				return (CRYPT_ERROR);
			out[got++] = (unsigned char)(v >> 16);
			out[got++] = (unsigned char)(v >> 8);
			out[got++] = (unsigned char)v;
			v = 0;
			k = 0;
		}
	}
	if (k == 1 || got + (k ? k - 1 : 0) > *outlen)
		return (CRYPT_ERROR);
	if (k == 2)
		out[got++] = (unsigned char)(v >> 4);
	else if (k == 3) {
		out[got++] = (unsigned char)(v >> 10);
		out[got++] = (unsigned char)(v >> 2);
	}
	*outlen = got;
	return (CRYPT_OK);
}

int
mp_init(mp_int *a)
{
	memset(a, 0, sizeof(*a));
	return (MP_OKAY);
}

void
mp_clear(mp_int *a)
{
	memset(a, 0, sizeof(*a));
}

void
mp_zero(mp_int *a)
{
	memset(a, 0, sizeof(*a));
}

int
mp_from_ubin(mp_int *a, const unsigned char *b, size_t n)
{
	while (n && *b == 0) {
		b++;
		n--;
	}
	if (n > sizeof(a->b))
		return (MP_VAL);
	memcpy(a->b, b, n);
	a->used = n;
	return (MP_OKAY);
}

int
mp_to_ubin(const mp_int *a, unsigned char *b, size_t max, size_t *n)
{
	if (a->used > max)
		return (MP_VAL);
	memcpy(b, a->b, a->used);
	if (n)
		*n = a->used;
	return (MP_OKAY);
}

int
mp_count_bits(const mp_int *a)
{
	int n;
	unsigned v;

	if (a->used == 0)
		return (0);
	n = 8 * (a->used - 1);
	for (v = a->b[0]; v; v >>= 1)
		n++;
	return (n);
}
