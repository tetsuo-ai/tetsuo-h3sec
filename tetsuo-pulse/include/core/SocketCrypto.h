/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETCRYPTO_INCLUDED
#define SOCKETCRYPTO_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "core/Except.h"


#define SOCKET_CRYPTO_SHA1_SIZE 20


#define SOCKET_CRYPTO_SHA256_SIZE 32


#define SOCKET_CRYPTO_SHA384_SIZE 48


#define SOCKET_CRYPTO_MD5_SIZE 16


#define SOCKET_CRYPTO_WEBSOCKET_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


#define SOCKET_CRYPTO_WEBSOCKET_KEY_SIZE 25


#define SOCKET_CRYPTO_WEBSOCKET_ACCEPT_SIZE 29


extern const Except_T SocketCrypto_Failed;


extern void SocketCrypto_sha1 (const void *input,
                               size_t input_len,
                               unsigned char output[SOCKET_CRYPTO_SHA1_SIZE]);


extern void
SocketCrypto_sha256 (const void *input,
                     size_t input_len,
                     unsigned char output[SOCKET_CRYPTO_SHA256_SIZE]);


extern void SocketCrypto_md5 (const void *input,
                              size_t input_len,
                              unsigned char output[SOCKET_CRYPTO_MD5_SIZE]);


extern void
SocketCrypto_hmac_sha256 (const void *key,
                          size_t key_len,
                          const void *data,
                          size_t data_len,
                          unsigned char output[SOCKET_CRYPTO_SHA256_SIZE]);


extern void
SocketCrypto_hkdf_extract (const void *salt,
                           size_t salt_len,
                           const void *ikm,
                           size_t ikm_len,
                           unsigned char prk[SOCKET_CRYPTO_SHA256_SIZE]);


extern void SocketCrypto_hkdf_expand_label (const unsigned char *prk,
                                            size_t prk_len,
                                            const char *label,
                                            const void *context,
                                            size_t context_len,
                                            unsigned char *output,
                                            size_t output_len);


#define SOCKET_CRYPTO_AEAD_TAG_SIZE 16


#define SOCKET_CRYPTO_AEAD_IV_SIZE 12


#define SOCKET_CRYPTO_AES128_KEY_SIZE 16


#define SOCKET_CRYPTO_AES256_KEY_SIZE 32


#define SOCKET_CRYPTO_CHACHA20_KEY_SIZE 32


typedef enum
{
  SOCKET_CRYPTO_AEAD_AES_128_GCM = 0,
  SOCKET_CRYPTO_AEAD_AES_256_GCM = 1,
  SOCKET_CRYPTO_AEAD_CHACHA20_POLY1305 = 2
} SocketCrypto_AeadAlg;


extern void
SocketCrypto_aead_encrypt (SocketCrypto_AeadAlg alg,
                           const unsigned char *key,
                           size_t key_len,
                           const unsigned char *nonce,
                           size_t nonce_len,
                           const unsigned char *plaintext,
                           size_t plaintext_len,
                           const unsigned char *aad,
                           size_t aad_len,
                           unsigned char *ciphertext,
                           unsigned char tag[SOCKET_CRYPTO_AEAD_TAG_SIZE]);


extern int
SocketCrypto_aead_decrypt (SocketCrypto_AeadAlg alg,
                           const unsigned char *key,
                           size_t key_len,
                           const unsigned char *nonce,
                           size_t nonce_len,
                           const unsigned char *ciphertext,
                           size_t ciphertext_len,
                           const unsigned char *aad,
                           size_t aad_len,
                           const unsigned char tag[SOCKET_CRYPTO_AEAD_TAG_SIZE],
                           unsigned char *plaintext);


extern ssize_t SocketCrypto_base64_encode (const void *input,
                                           size_t input_len,
                                           char *output,
                                           size_t output_size);


extern ssize_t SocketCrypto_base64_decode (const char *input,
                                           size_t input_len,
                                           unsigned char *output,
                                           size_t output_size);


extern size_t SocketCrypto_base64_encoded_size (size_t input_len);


extern size_t SocketCrypto_base64_decoded_size (size_t input_len);


extern void SocketCrypto_hex_encode (const void *input,
                                     size_t input_len,
                                     char *output,
                                     int lowercase);


extern ssize_t SocketCrypto_hex_decode (const char *input,
                                        size_t input_len,
                                        unsigned char *output,
                                        size_t output_capacity);


extern int SocketCrypto_random_bytes (void *output, size_t len);


extern uint32_t SocketCrypto_random_uint32 (void);


extern void SocketCrypto_cleanup (void);


extern int SocketCrypto_websocket_accept (
    const char *client_key, char output[SOCKET_CRYPTO_WEBSOCKET_ACCEPT_SIZE]);


extern int
SocketCrypto_websocket_key (char output[SOCKET_CRYPTO_WEBSOCKET_KEY_SIZE]);


extern void SocketCrypto_cleanup (void);


extern int
SocketCrypto_secure_compare (const void *a, const void *b, size_t len);


extern void SocketCrypto_secure_clear (void *ptr, size_t len);

#endif
