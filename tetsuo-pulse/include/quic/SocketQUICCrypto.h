/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICCRYPTO_INCLUDED
#define SOCKETQUICCRYPTO_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/SocketCrypto.h"
#include "quic/SocketQUICConnectionID.h"
#include "quic/SocketQUICPacket.h"


#define QUIC_INITIAL_SALT_LEN 20


typedef enum
{
  QUIC_CRYPTO_OK = 0,
  QUIC_CRYPTO_ERROR_NULL,
  QUIC_CRYPTO_ERROR_VERSION,
  QUIC_CRYPTO_ERROR_HKDF,
  QUIC_CRYPTO_ERROR_NO_TLS,
  QUIC_CRYPTO_ERROR_AEAD,
  QUIC_CRYPTO_ERROR_SECRET_LEN,
  QUIC_CRYPTO_ERROR_BUFFER,
  QUIC_CRYPTO_ERROR_TAG,
  QUIC_CRYPTO_ERROR_INPUT
} SocketQUICCrypto_Result;


typedef enum
{
  QUIC_AEAD_AES_128_GCM = 0,
  QUIC_AEAD_AES_256_GCM,
  QUIC_AEAD_CHACHA20_POLY1305,
  QUIC_AEAD_COUNT
} SocketQUIC_AEAD;


#define QUIC_PACKET_KEY_MAX_LEN 32


#define QUIC_PACKET_IV_LEN 12


#define QUIC_PACKET_HP_MAX_LEN 32


typedef struct SocketQUICPacketKeys
{
  uint8_t key[QUIC_PACKET_KEY_MAX_LEN];
  uint8_t iv[QUIC_PACKET_IV_LEN];
  uint8_t hp_key[QUIC_PACKET_HP_MAX_LEN];
  size_t key_len;
  size_t hp_len;
  SocketQUIC_AEAD aead;
} SocketQUICPacketKeys_T;


typedef struct SocketQUICCryptoSecrets
{
  uint8_t initial_secret[SOCKET_CRYPTO_SHA256_SIZE];


  uint8_t client_initial_secret[SOCKET_CRYPTO_SHA256_SIZE];


  uint8_t server_initial_secret[SOCKET_CRYPTO_SHA256_SIZE];


} SocketQUICCryptoSecrets_T;


extern SocketQUICCrypto_Result
SocketQUICCrypto_derive_initial_keys (const SocketQUICConnectionID_T *dcid,
                                      uint32_t version,
                                      SocketQUICInitialKeys_T *keys);


extern SocketQUICCrypto_Result
SocketQUICCrypto_derive_initial_secrets (const SocketQUICConnectionID_T *dcid,
                                         uint32_t version,
                                         SocketQUICCryptoSecrets_T *secrets,
                                         SocketQUICInitialKeys_T *keys);


extern SocketQUICCrypto_Result
SocketQUICCrypto_derive_traffic_keys (const uint8_t *secret,
                                      size_t secret_len,
                                      uint8_t *key,
                                      uint8_t *iv,
                                      uint8_t *hp_key);


extern SocketQUICCrypto_Result
SocketQUICCrypto_get_initial_salt (uint32_t version,
                                   const uint8_t **salt,
                                   size_t *salt_len);


extern void SocketQUICCryptoSecrets_clear (SocketQUICCryptoSecrets_T *secrets);


extern SocketQUICCrypto_Result
SocketQUICCrypto_derive_packet_keys (const uint8_t *secret,
                                     size_t secret_len,
                                     SocketQUIC_AEAD aead,
                                     SocketQUICPacketKeys_T *keys);


extern SocketQUICCrypto_Result SocketQUICCrypto_get_aead_key_sizes (
    SocketQUIC_AEAD aead, size_t *key_len, size_t *iv_len, size_t *hp_len);


extern SocketQUICCrypto_Result
SocketQUICCrypto_get_aead_secret_len (SocketQUIC_AEAD aead, size_t *secret_len);


extern void SocketQUICPacketKeys_init (SocketQUICPacketKeys_T *keys);


extern void SocketQUICPacketKeys_clear (SocketQUICPacketKeys_T *keys);


extern const char *SocketQUIC_AEAD_string (SocketQUIC_AEAD aead);


extern SocketQUICCrypto_Result
SocketQUICCrypto_encrypt_payload (const SocketQUICPacketKeys_T *keys,
                                  uint64_t packet_number,
                                  const uint8_t *header,
                                  size_t header_len,
                                  const uint8_t *plaintext,
                                  size_t plaintext_len,
                                  uint8_t *ciphertext,
                                  size_t *ciphertext_len);


extern SocketQUICCrypto_Result
SocketQUICCrypto_decrypt_payload (const SocketQUICPacketKeys_T *keys,
                                  uint64_t packet_number,
                                  const uint8_t *header,
                                  size_t header_len,
                                  const uint8_t *ciphertext,
                                  size_t ciphertext_len,
                                  uint8_t *plaintext,
                                  size_t *plaintext_len);


#define QUIC_HP_SAMPLE_LEN 16


#define QUIC_HP_MASK_LEN 5


extern SocketQUICCrypto_Result
SocketQUICCrypto_protect_header (const uint8_t *hp_key,
                                 size_t hp_key_len,
                                 SocketQUIC_AEAD aead,
                                 uint8_t *packet,
                                 size_t packet_len,
                                 size_t pn_offset);


extern SocketQUICCrypto_Result
SocketQUICCrypto_unprotect_header (const uint8_t *hp_key,
                                   size_t hp_key_len,
                                   SocketQUIC_AEAD aead,
                                   uint8_t *packet,
                                   size_t packet_len,
                                   size_t pn_offset);


extern SocketQUICCrypto_Result
SocketQUICCrypto_protect_header_ex (const SocketQUICPacketKeys_T *keys,
                                    uint8_t *packet,
                                    size_t packet_len,
                                    size_t pn_offset);


extern SocketQUICCrypto_Result
SocketQUICCrypto_unprotect_header_ex (const SocketQUICPacketKeys_T *keys,
                                      uint8_t *packet,
                                      size_t packet_len,
                                      size_t pn_offset);


#define QUIC_SECRET_MAX_LEN 48


#define QUIC_AEAD_AES_GCM_CONFIDENTIALITY_LIMIT (1ULL << 23)


#define QUIC_AEAD_AES_GCM_INTEGRITY_LIMIT (1ULL << 52)


#define QUIC_AEAD_CHACHA20_INTEGRITY_LIMIT (1ULL << 36)


#define QUIC_KEY_PHASE_BIT 0x04


typedef struct SocketQUICKeyUpdate
{
  SocketQUICPacketKeys_T write_keys;
  uint8_t write_secret[QUIC_SECRET_MAX_LEN];
  size_t write_secret_len;


  SocketQUICPacketKeys_T read_keys;
  uint8_t read_secret[QUIC_SECRET_MAX_LEN];
  size_t read_secret_len;


  SocketQUICPacketKeys_T prev_read_keys;
  int prev_read_keys_valid;


  SocketQUICPacketKeys_T next_read_keys;
  uint8_t next_read_secret[QUIC_SECRET_MAX_LEN];
  int next_read_keys_valid;


  int key_phase;
  uint32_t generation;


  uint64_t lowest_pn_current_phase;
  uint64_t highest_acked_pn;
  int update_permitted;


  uint64_t packets_encrypted;
  uint64_t packets_decrypted;
  uint64_t decryption_failures;


  SocketQUIC_AEAD aead;


  int initialized;

} SocketQUICKeyUpdate_T;


extern void SocketQUICKeyUpdate_init (SocketQUICKeyUpdate_T *state);


extern void SocketQUICKeyUpdate_clear (SocketQUICKeyUpdate_T *state);


extern SocketQUICCrypto_Result
SocketQUICKeyUpdate_set_initial_keys (SocketQUICKeyUpdate_T *state,
                                      const uint8_t *write_secret,
                                      const uint8_t *read_secret,
                                      size_t secret_len,
                                      SocketQUIC_AEAD aead);


extern SocketQUICCrypto_Result
SocketQUICCrypto_derive_next_secret (const uint8_t *current_secret,
                                     size_t secret_len,
                                     SocketQUIC_AEAD aead,
                                     uint8_t *next_secret);


extern int
SocketQUICKeyUpdate_can_initiate (const SocketQUICKeyUpdate_T *state);


extern SocketQUICCrypto_Result
SocketQUICKeyUpdate_initiate (SocketQUICKeyUpdate_T *state);


extern SocketQUICCrypto_Result
SocketQUICKeyUpdate_process_received (SocketQUICKeyUpdate_T *state,
                                      int received_phase);


extern SocketQUICCrypto_Result
SocketQUICKeyUpdate_get_read_keys (const SocketQUICKeyUpdate_T *state,
                                   int received_phase,
                                   uint64_t packet_number,
                                   const SocketQUICPacketKeys_T **keys);


extern void SocketQUICKeyUpdate_on_packet_sent (SocketQUICKeyUpdate_T *state,
                                                uint64_t packet_number);


extern void SocketQUICKeyUpdate_on_ack_received (SocketQUICKeyUpdate_T *state,
                                                 uint64_t acked_pn);


extern void SocketQUICKeyUpdate_on_encrypt (SocketQUICKeyUpdate_T *state);


extern void SocketQUICKeyUpdate_on_decrypt (SocketQUICKeyUpdate_T *state);


extern void
SocketQUICKeyUpdate_on_decrypt_failure (SocketQUICKeyUpdate_T *state);


extern int SocketQUICKeyUpdate_confidentiality_limit_reached (
    const SocketQUICKeyUpdate_T *state);


extern int SocketQUICKeyUpdate_integrity_limit_exceeded (
    const SocketQUICKeyUpdate_T *state);


extern uint64_t
SocketQUICCrypto_get_confidentiality_limit (SocketQUIC_AEAD aead);


extern uint64_t SocketQUICCrypto_get_integrity_limit (SocketQUIC_AEAD aead);


static inline int
SocketQUICCrypto_get_key_phase (uint8_t first_byte)
{
  return (first_byte & QUIC_KEY_PHASE_BIT) ? 1 : 0;
}


static inline void
SocketQUICCrypto_set_key_phase (uint8_t *first_byte, int phase)
{
  if (phase)
    *first_byte |= QUIC_KEY_PHASE_BIT;
  else
    *first_byte &= (uint8_t)~QUIC_KEY_PHASE_BIT;
}


extern const char *
SocketQUICCrypto_result_string (SocketQUICCrypto_Result result);


#endif
