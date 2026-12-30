#include "includes.h"
#include "dbutil.h"
#include "crypto_desc.h"

/* 80286: only the hashes, which are in bsd/crypt.c */
void crypto_init() {
	if (register_hash(&sha256_desc) == -1 || register_hash(&sha512_desc) == -1) {
		dropbear_exit("Error registering crypto");
	}
}
