/*
This file is part of Darling.

Copyright (C) 2026 Darling Developers

Darling is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Darling is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Darling.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "dsmos.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mldr_blowfish.h"

// E_k(0): Finder's first protected page is all zeros, so its first ciphertext block is the encryption of
// zero under the right key. Checking it rejects a wrong key without keeping the key.
static const uint32_t kcv_left = 0x40cf692eU;
static const uint32_t kcv_right = 0xbc9047a5U;

static mldr_blowfish_ctx dsmos_ctx;
static int dsmos_state; // 0 = not tried, 1 = ready, negative = the init error

static void wipe(void* p, size_t n)
{
	volatile unsigned char* v = p;
	while (n--)
		*v++ = 0;
}

static uint32_t read_be32(const unsigned char* p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void write_be32(unsigned char* p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

int mldr_dsmos_init(const char* key, size_t len)
{
	if (key == NULL)
		return -ENOKEY;
	if (len != MLDR_DSMOS_KEY_LEN)
		return -EINVAL;

	uint8_t copy[MLDR_DSMOS_KEY_LEN];
	memcpy(copy, key, sizeof(copy));
	mldr_blowfish_init(&dsmos_ctx, copy, sizeof(copy));
	wipe(copy, sizeof(copy));

	uint32_t left = 0, right = 0;
	mldr_blowfish_encrypt(&dsmos_ctx, &left, &right);
	if (left != kcv_left || right != kcv_right)
	{
		wipe(&dsmos_ctx, sizeof(dsmos_ctx));
		return -EKEYREJECTED;
	}
	return 0;
}

void mldr_dsmos_decrypt_page(void* page)
{
	unsigned char* p = page;
	uint32_t prev_left = 0, prev_right = 0;

	for (size_t i = 0; i < MLDR_DSMOS_PAGE_SIZE; i += 8)
	{
		uint32_t left = read_be32(p + i);
		uint32_t right = read_be32(p + i + 4);
		uint32_t plain_left = left;
		uint32_t plain_right = right;

		mldr_blowfish_decrypt(&dsmos_ctx, &plain_left, &plain_right);
		write_be32(p + i, plain_left ^ prev_left);
		write_be32(p + i + 4, plain_right ^ prev_right);
		prev_left = left;
		prev_right = right;
	}
}

void mldr_dsmos_require(const char* segname)
{
	if (dsmos_state == 0)
	{
		const char* key = getenv(MLDR_DSMOS_KEY_ENV);
		int err = mldr_dsmos_init(key, key ? strlen(key) : 0);
		dsmos_state = err == 0 ? 1 : err;
	}
	if (dsmos_state == 1)
		return;

	const char* reason;
	switch (dsmos_state)
	{
		case -ENOKEY: reason = MLDR_DSMOS_KEY_ENV " is not set"; break;
		case -EINVAL: reason = MLDR_DSMOS_KEY_ENV " does not have the expected length of 64 bytes"; break;
		default: reason = MLDR_DSMOS_KEY_ENV " failed the key check"; break;
	}
	fprintf(stderr, "Segment %.16s is encrypted (SG_PROTECTED_VERSION_1) and cannot be decrypted: %s.\n",
		segname, reason);
	exit(1);
}
