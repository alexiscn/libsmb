/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2019 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#if !defined(_MSC_VER) && !defined(PS2_EE_PLATFORM) && !defined(PS2_IOP_PLATFORM)
#include <arpa/inet.h>
#endif /* !_MSC_VER && !PS2_EE_PLATFORM !PS2_IOP_PLATFORM */

#include <stdio.h>
#include <string.h>

#include "compat.h"

#include "aes.h"
#include "aes128ccm.h"
#include "aes-armv8.h"

typedef uint8_t ccm_key;

static inline void ccm_encrypt_block(const ccm_key *key, uint8_t in[16], uint8_t out[16])
{
        AES128_ECB_encrypt(in, key, out);
}

static inline void ccm_mac_block(const ccm_key *key, const uint8_t b[16], uint8_t y[16])
{
        unsigned i;

        for (i = 0; i < 16; i++) {
                y[i] ^= b[i];
        }
        AES128_ECB_encrypt(y, key, y);
}

#define CCM_TARGET
#include "aes128ccm-private.h"

int aes128ccm_encrypt(unsigned char *key,
                      unsigned char *nonce, size_t nlen,
                      unsigned char *aad, size_t alen,
                      unsigned char *p, size_t plen,
                      unsigned char *m, size_t mlen)
{
#if SMB2_ARMV8_AES
        if (smb2_armv8_available()) {
                return aes128ccm_armv8_encrypt(key, nonce, nlen, aad, alen, p, plen, m, mlen);
        }
#endif
        return ccm_encrypt(key, nonce, nlen, aad, alen, p, plen, m, mlen);
}

int aes128ccm_decrypt(unsigned char *key,
                      unsigned char *nonce, size_t nlen,
                      unsigned char *aad, size_t alen,
                      unsigned char *p, size_t plen,
                      unsigned char *m, size_t mlen)
{
#if SMB2_ARMV8_AES
        if (smb2_armv8_available()) {
                return aes128ccm_armv8_decrypt(key, nonce, nlen, aad, alen, p, plen, m, mlen);
        }
#endif
        return ccm_decrypt(key, nonce, nlen, aad, alen, p, plen, m, mlen);
}
