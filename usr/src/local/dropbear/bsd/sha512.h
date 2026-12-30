#include <sys/types.h>
#include <stdint.h>
#include <string.h>
typedef struct {
	uint32_t h[16];		/* 8 64-bit words, each high half first */
	uint32_t len;
	unsigned char buf[128];
} s512_ctx;
void s512_init(s512_ctx *c);
void s512_update(s512_ctx *c, const void *data, size_t n);
void s512_final(s512_ctx *c, unsigned char out[64]);
