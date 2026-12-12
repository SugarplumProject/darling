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

#ifndef _MLDR_DSMOS_H_
#define _MLDR_DSMOS_H_

#include <stddef.h>
#include <stdint.h>
#include <errno.h>

// Linux errno values, for building the tests on macOS
#ifndef ENOKEY
#define ENOKEY 126
#endif
#ifndef EKEYREJECTED
#define EKEYREJECTED 129
#endif

// Apple's "Don't Steal Mac OS X" segment encryption. XNU decrypts the pages of a segment with
// SG_PROTECTED_VERSION_1 in its pager (unprotect_dsmos_segment in bsd/kern/mach_loader.c); mldr maps the
// file as is, so it decrypts them after mapping. The key comes from DARLING_DSMOS_KEY and is never stored in
// the build or on disk by mldr.

#define MLDR_SG_PROTECTED_VERSION_1 0x8
#define MLDR_DSMOS_KEY_ENV "DARLING_DSMOS_KEY"
#define MLDR_DSMOS_KEY_LEN 64
#define MLDR_DSMOS_PAGE_SIZE 4096
// APPLE_UNPROTECTED_HEADER_SIZE: slice bytes below this offset are plaintext
#define MLDR_DSMOS_UNPROTECTED_SIZE (3 * MLDR_DSMOS_PAGE_SIZE)

// Sets up the cipher from a key of exactly MLDR_DSMOS_KEY_LEN bytes and checks it by encrypting a zero block.
// Returns 0, -ENOKEY (key == NULL), -EINVAL (wrong length) or -EKEYREJECTED (key check failed).
int mldr_dsmos_init(const char* key, size_t len);

// Decrypts one MLDR_DSMOS_PAGE_SIZE page in place (Blowfish CBC, zero IV for each page, big-endian words).
// mldr_dsmos_init must have succeeded.
void mldr_dsmos_decrypt_page(void* page);

// Initializes from the environment on first use. If that fails, prints why (never the key) for the named
// protected segment and exits with status 1, so that encrypted pages are never run.
void mldr_dsmos_require(const char* segname);

#endif
