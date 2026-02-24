/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICCrypto.h"

#include <string.h>

#include "core/SocketUtil.h"
#include "quic/SocketQUICConstants.h"
#include "quic/SocketQUICVersion.h"

#ifdef SOCKET_HAS_TLS
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#endif


static const uint8_t quic_v1_initial_salt[QUIC_INITIAL_SALT_LEN]
    = { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a };


static const uint8_t quic_v2_initial_salt[QUIC_INITIAL_SALT_LEN]
    = { 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
        0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 };


static const char label_client_in[] = "client in";
static const char label_server_in[] = "server in";
static const char label_quic_key[] = "quic key";
static const char label_quic_iv[] = "quic iv";
static const char label_quic_hp[] = "quic hp";


static const char *result_strings[]
    = { [QUIC_CRYPTO_OK] = "OK",
        [QUIC_CRYPTO_ERROR_NULL] = "NULL pointer argument",
        [QUIC_CRYPTO_ERROR_VERSION] = "Unsupported QUIC version",
        [QUIC_CRYPTO_ERROR_HKDF] = "HKDF operation failed",
        [QUIC_CRYPTO_ERROR_NO_TLS] = "TLS support not available",
        [QUIC_CRYPTO_ERROR_AEAD] = "Invalid AEAD algorithm",
        [QUIC_CRYPTO_ERROR_SECRET_LEN] = "Secret length mismatch for AEAD",
        [QUIC_CRYPTO_ERROR_BUFFER] = "Output buffer too small",
        [QUIC_CRYPTO_ERROR_TAG] = "AEAD tag verification failed",
        [QUIC_CRYPTO_ERROR_INPUT] = "Invalid input" };


static const struct
{
  size_t key_len;
  size_t iv_len;
  size_t hp_len;
  size_t secret_len;
  const char *hash_alg;
} aead_params[QUIC_AEAD_COUNT] = {
  [QUIC_AEAD_AES_128_GCM] = { 16, 12, 16, 32, "SHA256" },
  [QUIC_AEAD_AES_256_GCM] = { 32, 12, 32, 48, "SHA384" },
  [QUIC_AEAD_CHACHA20_POLY1305] = { 32, 12, 32, 32, "SHA256" },
};


static const char *aead_strings[QUIC_AEAD_COUNT] = {
  [QUIC_AEAD_AES_128_GCM] = "AES-128-GCM",
  [QUIC_AEAD_AES_256_GCM] = "AES-256-GCM",
  [QUIC_AEAD_CHACHA20_POLY1305] = "ChaCha20-Poly1305",
};

#define RESULT_COUNT (sizeof (result_strings) / sizeof (result_strings[0]))

const char *
SocketQUICCrypto_result_string (SocketQUICCrypto_Result result)
{
  if ((size_t)result < RESULT_COUNT && result_strings[result] != NULL)
    return result_strings[result];
  return "UNKNOWN";
}

#ifdef SOCKET_HAS_TLS


static int
hkdf_extract (const uint8_t *salt,
              size_t salt_len,
              const uint8_t *ikm,
              size_t ikm_len,
              uint8_t *prk,
              size_t prk_len)
{
  EVP_KDF *kdf = NULL;
  EVP_KDF_CTX *kctx = NULL;
  OSSL_PARAM params[5];
  int result = -1;
  int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;

  kdf = EVP_KDF_fetch (NULL, "HKDF", NULL);
  if (kdf == NULL)
    goto cleanup;

  kctx = EVP_KDF_CTX_new (kdf);
  if (kctx == NULL)
    goto cleanup;

  params[0]
      = OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
  params[1] = OSSL_PARAM_construct_octet_string (
      OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
  params[2] = OSSL_PARAM_construct_octet_string (
      OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
  params[3] = OSSL_PARAM_construct_int (OSSL_KDF_PARAM_MODE, &mode);
  params[4] = OSSL_PARAM_construct_end ();

  if (EVP_KDF_derive (kctx, prk, prk_len, params) <= 0)
    goto cleanup;

  result = 0;

cleanup:
  EVP_KDF_CTX_free (kctx);
  EVP_KDF_free (kdf);
  return result;
}


static int
build_hkdf_label (const char *label,
                  size_t label_len,
                  const uint8_t *context,
                  size_t context_len,
                  size_t output_len,
                  uint8_t *hkdf_label,
                  size_t *hkdf_label_len)
{
  *hkdf_label_len = 0;


  hkdf_label[(*hkdf_label_len)++] = (uint8_t)((output_len >> 8) & 0xFF);
  hkdf_label[(*hkdf_label_len)++] = (uint8_t)(output_len & 0xFF);


  size_t full_label_len = QUIC_HKDF_TLS13_PREFIX_LEN + label_len;
  hkdf_label[(*hkdf_label_len)++] = (uint8_t)full_label_len;


  if (*hkdf_label_len + QUIC_HKDF_TLS13_PREFIX_LEN > QUIC_HKDF_LABEL_MAX_SIZE)
    return -1;
  memcpy (hkdf_label + *hkdf_label_len, "tls13 ", QUIC_HKDF_TLS13_PREFIX_LEN);
  *hkdf_label_len += QUIC_HKDF_TLS13_PREFIX_LEN;


  if (*hkdf_label_len + label_len > QUIC_HKDF_LABEL_MAX_SIZE)
    return -1;
  memcpy (hkdf_label + *hkdf_label_len, label, label_len);
  *hkdf_label_len += label_len;


  hkdf_label[(*hkdf_label_len)++] = (uint8_t)context_len;
  if (context_len > 0)
    {
      if (*hkdf_label_len + context_len > QUIC_HKDF_LABEL_MAX_SIZE)
        return -1;
      memcpy (hkdf_label + *hkdf_label_len, context, context_len);
      *hkdf_label_len += context_len;
    }

  return 0;
}


static int
hkdf_expand_label_ex (const uint8_t *secret,
                      size_t secret_len,
                      const char *hash_alg,
                      const char *label,
                      size_t label_len,
                      const uint8_t *context,
                      size_t context_len,
                      uint8_t *output,
                      size_t output_len)
{
  EVP_KDF *kdf = NULL;
  EVP_KDF_CTX *kctx = NULL;
  OSSL_PARAM params[5];
  uint8_t hkdf_label[QUIC_HKDF_LABEL_MAX_SIZE];
  size_t hkdf_label_len = 0;
  int result = -1;
  int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;

  if (build_hkdf_label (label,
                        label_len,
                        context,
                        context_len,
                        output_len,
                        hkdf_label,
                        &hkdf_label_len)
      < 0)
    goto cleanup;

  kdf = EVP_KDF_fetch (NULL, "HKDF", NULL);
  if (kdf == NULL)
    goto cleanup;

  kctx = EVP_KDF_CTX_new (kdf);
  if (kctx == NULL)
    goto cleanup;

  params[0] = OSSL_PARAM_construct_utf8_string (
      OSSL_KDF_PARAM_DIGEST, (char *)hash_alg, 0);
  params[1] = OSSL_PARAM_construct_octet_string (
      OSSL_KDF_PARAM_KEY, (void *)secret, secret_len);
  params[2] = OSSL_PARAM_construct_octet_string (
      OSSL_KDF_PARAM_INFO, hkdf_label, hkdf_label_len);
  params[3] = OSSL_PARAM_construct_int (OSSL_KDF_PARAM_MODE, &mode);
  params[4] = OSSL_PARAM_construct_end ();

  if (EVP_KDF_derive (kctx, output, output_len, params) <= 0)
    goto cleanup;

  result = 0;

cleanup:
  EVP_KDF_CTX_free (kctx);
  EVP_KDF_free (kdf);
  SocketCrypto_secure_clear (hkdf_label, sizeof (hkdf_label));
  return result;
}


static int
hkdf_expand_label (const uint8_t *secret,
                   size_t secret_len,
                   const char *label,
                   size_t label_len,
                   const uint8_t *context,
                   size_t context_len,
                   uint8_t *output,
                   size_t output_len)
{
  return hkdf_expand_label_ex (secret,
                               secret_len,
                               "SHA256",
                               label,
                               label_len,
                               context,
                               context_len,
                               output,
                               output_len);
}

#endif

SocketQUICCrypto_Result
SocketQUICCrypto_get_initial_salt (uint32_t version,
                                   const uint8_t **salt,
                                   size_t *salt_len)
{
  if (salt == NULL || salt_len == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  switch (version)
    {
    case QUIC_VERSION_1:
      *salt = quic_v1_initial_salt;
      *salt_len = QUIC_INITIAL_SALT_LEN;
      return QUIC_CRYPTO_OK;

    case QUIC_VERSION_2:
      *salt = quic_v2_initial_salt;
      *salt_len = QUIC_INITIAL_SALT_LEN;
      return QUIC_CRYPTO_OK;

    default:
      *salt = NULL;
      *salt_len = 0;
      return QUIC_CRYPTO_ERROR_VERSION;
    }
}

void
SocketQUICCryptoSecrets_clear (SocketQUICCryptoSecrets_T *secrets)
{
  if (secrets == NULL)
    return;
  SocketCrypto_secure_clear (secrets, sizeof (*secrets));
}

SocketQUICCrypto_Result
SocketQUICCrypto_derive_traffic_keys (const uint8_t *secret,
                                      size_t secret_len,
                                      uint8_t *key,
                                      uint8_t *iv,
                                      uint8_t *hp_key)
{
#ifdef SOCKET_HAS_TLS
  if (secret == NULL || key == NULL || iv == NULL || hp_key == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (secret_len != SOCKET_CRYPTO_SHA256_SIZE)
    return QUIC_CRYPTO_ERROR_HKDF;


  if (hkdf_expand_label (secret,
                         secret_len,
                         label_quic_key,
                         STRLEN_LIT (label_quic_key),
                         NULL,
                         0,
                         key,
                         QUIC_INITIAL_KEY_LEN)
      < 0)
    return QUIC_CRYPTO_ERROR_HKDF;


  if (hkdf_expand_label (secret,
                         secret_len,
                         label_quic_iv,
                         STRLEN_LIT (label_quic_iv),
                         NULL,
                         0,
                         iv,
                         QUIC_INITIAL_IV_LEN)
      < 0)
    return QUIC_CRYPTO_ERROR_HKDF;


  if (hkdf_expand_label (secret,
                         secret_len,
                         label_quic_hp,
                         STRLEN_LIT (label_quic_hp),
                         NULL,
                         0,
                         hp_key,
                         QUIC_INITIAL_HP_KEY_LEN)
      < 0)
    return QUIC_CRYPTO_ERROR_HKDF;

  return QUIC_CRYPTO_OK;

#else
  (void)secret;
  (void)secret_len;
  (void)key;
  (void)iv;
  (void)hp_key;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

SocketQUICCrypto_Result
SocketQUICCrypto_derive_initial_secrets (const SocketQUICConnectionID_T *dcid,
                                         uint32_t version,
                                         SocketQUICCryptoSecrets_T *secrets,
                                         SocketQUICInitialKeys_T *keys)
{
#ifdef SOCKET_HAS_TLS
  const uint8_t *salt;
  size_t salt_len;
  uint8_t local_initial_secret[SOCKET_CRYPTO_SHA256_SIZE];
  uint8_t local_client_secret[SOCKET_CRYPTO_SHA256_SIZE];
  uint8_t local_server_secret[SOCKET_CRYPTO_SHA256_SIZE];
  SocketQUICCrypto_Result result = QUIC_CRYPTO_ERROR_HKDF;

  if (dcid == NULL || keys == NULL)
    return QUIC_CRYPTO_ERROR_NULL;


  SocketQUICInitialKeys_init (keys);
  if (secrets != NULL)
    memset (secrets, 0, sizeof (*secrets));


  result = SocketQUICCrypto_get_initial_salt (version, &salt, &salt_len);
  if (result != QUIC_CRYPTO_OK)
    return result;


  if (hkdf_extract (salt,
                    salt_len,
                    dcid->data,
                    dcid->len,
                    local_initial_secret,
                    SOCKET_CRYPTO_SHA256_SIZE)
      < 0)
    {
      result = QUIC_CRYPTO_ERROR_HKDF;
      goto cleanup;
    }


  if (hkdf_expand_label (local_initial_secret,
                         SOCKET_CRYPTO_SHA256_SIZE,
                         label_client_in,
                         STRLEN_LIT (label_client_in),
                         NULL,
                         0,
                         local_client_secret,
                         SOCKET_CRYPTO_SHA256_SIZE)
      < 0)
    {
      result = QUIC_CRYPTO_ERROR_HKDF;
      goto cleanup;
    }


  if (hkdf_expand_label (local_initial_secret,
                         SOCKET_CRYPTO_SHA256_SIZE,
                         label_server_in,
                         STRLEN_LIT (label_server_in),
                         NULL,
                         0,
                         local_server_secret,
                         SOCKET_CRYPTO_SHA256_SIZE)
      < 0)
    {
      result = QUIC_CRYPTO_ERROR_HKDF;
      goto cleanup;
    }


  if (secrets != NULL)
    {
      memcpy (secrets->initial_secret,
              local_initial_secret,
              SOCKET_CRYPTO_SHA256_SIZE);
      memcpy (secrets->client_initial_secret,
              local_client_secret,
              SOCKET_CRYPTO_SHA256_SIZE);
      memcpy (secrets->server_initial_secret,
              local_server_secret,
              SOCKET_CRYPTO_SHA256_SIZE);
    }


  result = SocketQUICCrypto_derive_traffic_keys (local_client_secret,
                                                 SOCKET_CRYPTO_SHA256_SIZE,
                                                 keys->client_key,
                                                 keys->client_iv,
                                                 keys->client_hp_key);
  if (result != QUIC_CRYPTO_OK)
    goto cleanup;


  result = SocketQUICCrypto_derive_traffic_keys (local_server_secret,
                                                 SOCKET_CRYPTO_SHA256_SIZE,
                                                 keys->server_key,
                                                 keys->server_iv,
                                                 keys->server_hp_key);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketQUICInitialKeys_clear (keys);
      goto cleanup;
    }

  keys->initialized = 1;
  result = QUIC_CRYPTO_OK;

cleanup:
  SocketCrypto_secure_clear (local_initial_secret,
                             sizeof (local_initial_secret));
  SocketCrypto_secure_clear (local_client_secret, sizeof (local_client_secret));
  SocketCrypto_secure_clear (local_server_secret, sizeof (local_server_secret));
  return result;

#else
  (void)dcid;
  (void)version;
  (void)secrets;
  (void)keys;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

SocketQUICCrypto_Result
SocketQUICCrypto_derive_initial_keys (const SocketQUICConnectionID_T *dcid,
                                      uint32_t version,
                                      SocketQUICInitialKeys_T *keys)
{
  return SocketQUICCrypto_derive_initial_secrets (dcid, version, NULL, keys);
}

const char *
SocketQUIC_AEAD_string (SocketQUIC_AEAD aead)
{
  if (aead >= 0 && aead < QUIC_AEAD_COUNT)
    return aead_strings[aead];
  return "UNKNOWN";
}

SocketQUICCrypto_Result
SocketQUICCrypto_get_aead_key_sizes (SocketQUIC_AEAD aead,
                                     size_t *key_len,
                                     size_t *iv_len,
                                     size_t *hp_len)
{
  if (aead < 0 || aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;

  if (key_len != NULL)
    *key_len = aead_params[aead].key_len;
  if (iv_len != NULL)
    *iv_len = aead_params[aead].iv_len;
  if (hp_len != NULL)
    *hp_len = aead_params[aead].hp_len;

  return QUIC_CRYPTO_OK;
}

SocketQUICCrypto_Result
SocketQUICCrypto_get_aead_secret_len (SocketQUIC_AEAD aead, size_t *secret_len)
{
  if (aead < 0 || aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;

  if (secret_len != NULL)
    *secret_len = aead_params[aead].secret_len;

  return QUIC_CRYPTO_OK;
}

void
SocketQUICPacketKeys_init (SocketQUICPacketKeys_T *keys)
{
  if (keys == NULL)
    return;
  memset (keys, 0, sizeof (*keys));
}

void
SocketQUICPacketKeys_clear (SocketQUICPacketKeys_T *keys)
{
  if (keys == NULL)
    return;
  SocketCrypto_secure_clear (keys, sizeof (*keys));
}

SocketQUICCrypto_Result
SocketQUICCrypto_derive_packet_keys (const uint8_t *secret,
                                     size_t secret_len,
                                     SocketQUIC_AEAD aead,
                                     SocketQUICPacketKeys_T *keys)
{
#ifdef SOCKET_HAS_TLS
  size_t key_len, iv_len, hp_len;
  const char *hash_alg;

  if (secret == NULL || keys == NULL)
    return QUIC_CRYPTO_ERROR_NULL;


  if (aead < 0 || aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  key_len = aead_params[aead].key_len;
  iv_len = aead_params[aead].iv_len;
  hp_len = aead_params[aead].hp_len;
  hash_alg = aead_params[aead].hash_alg;


  if (secret_len != aead_params[aead].secret_len)
    return QUIC_CRYPTO_ERROR_SECRET_LEN;


  SocketQUICPacketKeys_init (keys);


  if (hkdf_expand_label_ex (secret,
                            secret_len,
                            hash_alg,
                            label_quic_key,
                            STRLEN_LIT (label_quic_key),
                            NULL,
                            0,
                            keys->key,
                            key_len)
      < 0)
    {
      SocketQUICPacketKeys_clear (keys);
      return QUIC_CRYPTO_ERROR_HKDF;
    }


  if (hkdf_expand_label_ex (secret,
                            secret_len,
                            hash_alg,
                            label_quic_iv,
                            STRLEN_LIT (label_quic_iv),
                            NULL,
                            0,
                            keys->iv,
                            iv_len)
      < 0)
    {
      SocketQUICPacketKeys_clear (keys);
      return QUIC_CRYPTO_ERROR_HKDF;
    }


  if (hkdf_expand_label_ex (secret,
                            secret_len,
                            hash_alg,
                            label_quic_hp,
                            STRLEN_LIT (label_quic_hp),
                            NULL,
                            0,
                            keys->hp_key,
                            hp_len)
      < 0)
    {
      SocketQUICPacketKeys_clear (keys);
      return QUIC_CRYPTO_ERROR_HKDF;
    }

  keys->key_len = key_len;
  keys->hp_len = hp_len;
  keys->aead = aead;

  return QUIC_CRYPTO_OK;

#else
  (void)secret;
  (void)secret_len;
  (void)aead;
  (void)keys;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}


static void
quic_form_nonce (const uint8_t iv[QUIC_PACKET_IV_LEN],
                 uint64_t packet_number,
                 uint8_t nonce[QUIC_PACKET_IV_LEN])
{
  if (packet_number > (uint64_t)4611686018427387903ULL)
    packet_number = 0;


  memcpy (nonce, iv, QUIC_PACKET_IV_LEN);


  for (int i = 0; i < 8; i++)
    {
      nonce[QUIC_PACKET_IV_LEN - 1 - i] ^= (uint8_t)(packet_number >> (8 * i));
    }
}


static SocketCrypto_AeadAlg
quic_aead_to_crypto_alg (SocketQUIC_AEAD aead)
{
  static const SocketCrypto_AeadAlg map[QUIC_AEAD_COUNT] = {
    [QUIC_AEAD_AES_128_GCM] = SOCKET_CRYPTO_AEAD_AES_128_GCM,
    [QUIC_AEAD_AES_256_GCM] = SOCKET_CRYPTO_AEAD_AES_256_GCM,
    [QUIC_AEAD_CHACHA20_POLY1305] = SOCKET_CRYPTO_AEAD_CHACHA20_POLY1305,
  };
  return map[aead];
}

SocketQUICCrypto_Result
SocketQUICCrypto_encrypt_payload (const SocketQUICPacketKeys_T *keys,
                                  uint64_t packet_number,
                                  const uint8_t *header,
                                  size_t header_len,
                                  const uint8_t *plaintext,
                                  size_t plaintext_len,
                                  uint8_t *ciphertext,
                                  size_t *ciphertext_len)
{
#ifdef SOCKET_HAS_TLS
  uint8_t nonce[QUIC_PACKET_IV_LEN];
  uint8_t tag[SOCKET_CRYPTO_AEAD_TAG_SIZE];
  size_t required_size;
  SocketCrypto_AeadAlg alg;


  if (keys == NULL || ciphertext == NULL || ciphertext_len == NULL)
    return QUIC_CRYPTO_ERROR_NULL;


  if (header == NULL && header_len > 0)
    return QUIC_CRYPTO_ERROR_NULL;


  if (plaintext == NULL && plaintext_len > 0)
    return QUIC_CRYPTO_ERROR_NULL;


  if (keys->aead < 0 || keys->aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  if (keys->key_len != aead_params[keys->aead].key_len)
    return QUIC_CRYPTO_ERROR_AEAD;


  required_size = plaintext_len + SOCKET_CRYPTO_AEAD_TAG_SIZE;
  if (*ciphertext_len < required_size)
    return QUIC_CRYPTO_ERROR_BUFFER;


  quic_form_nonce (keys->iv, packet_number, nonce);


  alg = quic_aead_to_crypto_alg (keys->aead);


  SocketCrypto_aead_encrypt (alg,
                             keys->key,
                             keys->key_len,
                             nonce,
                             QUIC_PACKET_IV_LEN,
                             plaintext,
                             plaintext_len,
                             header,
                             header_len,
                             ciphertext,
                             tag);


  memcpy (ciphertext + plaintext_len, tag, SOCKET_CRYPTO_AEAD_TAG_SIZE);


  *ciphertext_len = required_size;


  SocketCrypto_secure_clear (nonce, sizeof (nonce));

  return QUIC_CRYPTO_OK;

#else
  (void)keys;
  (void)packet_number;
  (void)header;
  (void)header_len;
  (void)plaintext;
  (void)plaintext_len;
  (void)ciphertext;
  (void)ciphertext_len;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

SocketQUICCrypto_Result
SocketQUICCrypto_decrypt_payload (const SocketQUICPacketKeys_T *keys,
                                  uint64_t packet_number,
                                  const uint8_t *header,
                                  size_t header_len,
                                  const uint8_t *ciphertext,
                                  size_t ciphertext_len,
                                  uint8_t *plaintext,
                                  size_t *plaintext_len)
{
#ifdef SOCKET_HAS_TLS
  uint8_t nonce[QUIC_PACKET_IV_LEN];
  size_t payload_len;
  int decrypt_result;
  SocketCrypto_AeadAlg alg;


  if (keys == NULL || plaintext == NULL || plaintext_len == NULL)
    return QUIC_CRYPTO_ERROR_NULL;


  if (header == NULL && header_len > 0)
    return QUIC_CRYPTO_ERROR_NULL;


  if (ciphertext == NULL || ciphertext_len < SOCKET_CRYPTO_AEAD_TAG_SIZE)
    return QUIC_CRYPTO_ERROR_INPUT;


  if (keys->aead < 0 || keys->aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  if (keys->key_len != aead_params[keys->aead].key_len)
    return QUIC_CRYPTO_ERROR_AEAD;


  payload_len = ciphertext_len - SOCKET_CRYPTO_AEAD_TAG_SIZE;


  if (*plaintext_len < payload_len)
    return QUIC_CRYPTO_ERROR_BUFFER;


  quic_form_nonce (keys->iv, packet_number, nonce);


  alg = quic_aead_to_crypto_alg (keys->aead);


  decrypt_result = SocketCrypto_aead_decrypt (alg,
                                              keys->key,
                                              keys->key_len,
                                              nonce,
                                              QUIC_PACKET_IV_LEN,
                                              ciphertext,
                                              payload_len,
                                              header,
                                              header_len,
                                              ciphertext + payload_len,
                                              plaintext);


  SocketCrypto_secure_clear (nonce, sizeof (nonce));


  if (decrypt_result != 0)
    return QUIC_CRYPTO_ERROR_TAG;


  *plaintext_len = payload_len;

  return QUIC_CRYPTO_OK;

#else
  (void)keys;
  (void)packet_number;
  (void)header;
  (void)header_len;
  (void)ciphertext;
  (void)ciphertext_len;
  (void)plaintext;
  (void)plaintext_len;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

#ifdef SOCKET_HAS_TLS


#define HP_SAMPLE_OFFSET 4


#define HEADER_FORM_LONG 0x80


#define HP_LONG_HEADER_MASK 0x0F


#define HP_SHORT_HEADER_MASK 0x1F


#define PN_LENGTH_MASK 0x03


static SocketQUICCrypto_Result
extract_hp_sample (const uint8_t *packet,
                   size_t packet_len,
                   size_t pn_offset,
                   uint8_t sample[QUIC_HP_SAMPLE_LEN])
{
  size_t sample_offset = pn_offset + HP_SAMPLE_OFFSET;


  if (sample_offset + QUIC_HP_SAMPLE_LEN > packet_len)
    return QUIC_CRYPTO_ERROR_INPUT;

  memcpy (sample, packet + sample_offset, QUIC_HP_SAMPLE_LEN);
  return QUIC_CRYPTO_OK;
}


static SocketQUICCrypto_Result
hp_mask_aes (const uint8_t *hp_key,
             size_t hp_key_len,
             const uint8_t sample[QUIC_HP_SAMPLE_LEN],
             uint8_t mask[QUIC_HP_MASK_LEN])
{
  EVP_CIPHER_CTX *ctx = NULL;
  const EVP_CIPHER *cipher = NULL;
  uint8_t encrypted[16];
  int out_len = 0;
  SocketQUICCrypto_Result result = QUIC_CRYPTO_ERROR_HKDF;


  if (hp_key_len == 16)
    cipher = EVP_aes_128_ecb ();
  else if (hp_key_len == 32)
    cipher = EVP_aes_256_ecb ();
  else
    return QUIC_CRYPTO_ERROR_AEAD;

  ctx = EVP_CIPHER_CTX_new ();
  if (ctx == NULL)
    goto cleanup;


  if (EVP_EncryptInit_ex (ctx, cipher, NULL, hp_key, NULL) != 1)
    goto cleanup;
  if (EVP_CIPHER_CTX_set_padding (ctx, 0) != 1)
    goto cleanup;


  if (EVP_EncryptUpdate (ctx, encrypted, &out_len, sample, QUIC_HP_SAMPLE_LEN)
      != 1)
    goto cleanup;


  memcpy (mask, encrypted, QUIC_HP_MASK_LEN);
  result = QUIC_CRYPTO_OK;

cleanup:
  EVP_CIPHER_CTX_free (ctx);
  SocketCrypto_secure_clear (encrypted, sizeof (encrypted));
  return result;
}


static SocketQUICCrypto_Result
hp_mask_chacha20 (const uint8_t hp_key[32],
                  const uint8_t sample[QUIC_HP_SAMPLE_LEN],
                  uint8_t mask[QUIC_HP_MASK_LEN])
{
  EVP_CIPHER_CTX *ctx = NULL;
  uint8_t chacha_iv[16];
  uint8_t zeros[5] = { 0 };
  uint8_t output[5];
  int out_len = 0;
  SocketQUICCrypto_Result result = QUIC_CRYPTO_ERROR_HKDF;


  memcpy (chacha_iv, sample, 4);
  memcpy (chacha_iv + 4, sample + 4, 12);

  ctx = EVP_CIPHER_CTX_new ();
  if (ctx == NULL)
    goto cleanup;

  if (EVP_EncryptInit_ex (ctx, EVP_chacha20 (), NULL, hp_key, chacha_iv) != 1)
    goto cleanup;


  if (EVP_EncryptUpdate (ctx, output, &out_len, zeros, QUIC_HP_MASK_LEN) != 1)
    goto cleanup;

  memcpy (mask, output, QUIC_HP_MASK_LEN);
  result = QUIC_CRYPTO_OK;

cleanup:
  EVP_CIPHER_CTX_free (ctx);
  SocketCrypto_secure_clear (chacha_iv, sizeof (chacha_iv));
  SocketCrypto_secure_clear (output, sizeof (output));
  return result;
}


static SocketQUICCrypto_Result
hp_generate_mask (const uint8_t *hp_key,
                  size_t hp_key_len,
                  SocketQUIC_AEAD aead,
                  const uint8_t sample[QUIC_HP_SAMPLE_LEN],
                  uint8_t mask[QUIC_HP_MASK_LEN])
{
  switch (aead)
    {
    case QUIC_AEAD_AES_128_GCM:
    case QUIC_AEAD_AES_256_GCM:
      return hp_mask_aes (hp_key, hp_key_len, sample, mask);

    case QUIC_AEAD_CHACHA20_POLY1305:
      if (hp_key_len != 32)
        return QUIC_CRYPTO_ERROR_AEAD;
      return hp_mask_chacha20 (hp_key, sample, mask);

    default:
      return QUIC_CRYPTO_ERROR_AEAD;
    }
}


static void
apply_hp_mask (uint8_t *packet,
               size_t pn_offset,
               size_t pn_length,
               const uint8_t mask[QUIC_HP_MASK_LEN])
{
  if (packet[0] & HEADER_FORM_LONG)
    packet[0] ^= mask[0] & HP_LONG_HEADER_MASK;
  else
    packet[0] ^= mask[0] & HP_SHORT_HEADER_MASK;


  for (size_t i = 0; i < pn_length; i++)
    packet[pn_offset + i] ^= mask[1 + i];
}

#endif

SocketQUICCrypto_Result
SocketQUICCrypto_protect_header (const uint8_t *hp_key,
                                 size_t hp_key_len,
                                 SocketQUIC_AEAD aead,
                                 uint8_t *packet,
                                 size_t packet_len,
                                 size_t pn_offset)
{
#ifdef SOCKET_HAS_TLS
  uint8_t sample[QUIC_HP_SAMPLE_LEN];
  uint8_t mask[QUIC_HP_MASK_LEN];
  size_t pn_length;
  SocketQUICCrypto_Result result;


  if (hp_key == NULL || packet == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (packet_len == 0 || pn_offset == 0)
    return QUIC_CRYPTO_ERROR_INPUT;


  if (aead < 0 || aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  pn_length = (packet[0] & PN_LENGTH_MASK) + 1;


  if (pn_offset + pn_length > packet_len)
    return QUIC_CRYPTO_ERROR_INPUT;


  result = extract_hp_sample (packet, packet_len, pn_offset, sample);
  if (result != QUIC_CRYPTO_OK)
    return result;


  result = hp_generate_mask (hp_key, hp_key_len, aead, sample, mask);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketCrypto_secure_clear (sample, sizeof (sample));
      return result;
    }


  apply_hp_mask (packet, pn_offset, pn_length, mask);


  SocketCrypto_secure_clear (sample, sizeof (sample));
  SocketCrypto_secure_clear (mask, sizeof (mask));

  return QUIC_CRYPTO_OK;

#else
  (void)hp_key;
  (void)hp_key_len;
  (void)aead;
  (void)packet;
  (void)packet_len;
  (void)pn_offset;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

SocketQUICCrypto_Result
SocketQUICCrypto_unprotect_header (const uint8_t *hp_key,
                                   size_t hp_key_len,
                                   SocketQUIC_AEAD aead,
                                   uint8_t *packet,
                                   size_t packet_len,
                                   size_t pn_offset)
{
#ifdef SOCKET_HAS_TLS
  uint8_t sample[QUIC_HP_SAMPLE_LEN];
  uint8_t mask[QUIC_HP_MASK_LEN];
  size_t pn_length;
  SocketQUICCrypto_Result result;
  uint8_t first_byte_mask;


  if (hp_key == NULL || packet == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (packet_len == 0 || pn_offset == 0)
    return QUIC_CRYPTO_ERROR_INPUT;


  if (aead < 0 || aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  result = extract_hp_sample (packet, packet_len, pn_offset, sample);
  if (result != QUIC_CRYPTO_OK)
    return result;


  result = hp_generate_mask (hp_key, hp_key_len, aead, sample, mask);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketCrypto_secure_clear (sample, sizeof (sample));
      return result;
    }


  first_byte_mask = (packet[0] & HEADER_FORM_LONG) ? HP_LONG_HEADER_MASK
                                                   : HP_SHORT_HEADER_MASK;
  packet[0] ^= mask[0] & first_byte_mask;


  pn_length = (packet[0] & PN_LENGTH_MASK) + 1;


  if (pn_offset + pn_length > packet_len)
    {
      SocketCrypto_secure_clear (sample, sizeof (sample));
      SocketCrypto_secure_clear (mask, sizeof (mask));
      return QUIC_CRYPTO_ERROR_INPUT;
    }


  for (size_t i = 0; i < pn_length; i++)
    packet[pn_offset + i] ^= mask[1 + i];


  SocketCrypto_secure_clear (sample, sizeof (sample));
  SocketCrypto_secure_clear (mask, sizeof (mask));

  return QUIC_CRYPTO_OK;

#else
  (void)hp_key;
  (void)hp_key_len;
  (void)aead;
  (void)packet;
  (void)packet_len;
  (void)pn_offset;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}

SocketQUICCrypto_Result
SocketQUICCrypto_protect_header_ex (const SocketQUICPacketKeys_T *keys,
                                    uint8_t *packet,
                                    size_t packet_len,
                                    size_t pn_offset)
{
  if (keys == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  return SocketQUICCrypto_protect_header (
      keys->hp_key, keys->hp_len, keys->aead, packet, packet_len, pn_offset);
}

SocketQUICCrypto_Result
SocketQUICCrypto_unprotect_header_ex (const SocketQUICPacketKeys_T *keys,
                                      uint8_t *packet,
                                      size_t packet_len,
                                      size_t pn_offset)
{
  if (keys == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  return SocketQUICCrypto_unprotect_header (
      keys->hp_key, keys->hp_len, keys->aead, packet, packet_len, pn_offset);
}


static const char label_quic_ku[] = "quic ku";

void
SocketQUICKeyUpdate_init (SocketQUICKeyUpdate_T *state)
{
  if (state == NULL)
    return;
  memset (state, 0, sizeof (*state));
  state->lowest_pn_current_phase = UINT64_MAX;
  state->initialized = 0;
}

void
SocketQUICKeyUpdate_clear (SocketQUICKeyUpdate_T *state)
{
  if (state == NULL)
    return;


  SocketQUICPacketKeys_clear (&state->write_keys);
  SocketQUICPacketKeys_clear (&state->read_keys);
  SocketQUICPacketKeys_clear (&state->prev_read_keys);
  SocketQUICPacketKeys_clear (&state->next_read_keys);

  SocketCrypto_secure_clear (state->write_secret, sizeof (state->write_secret));
  SocketCrypto_secure_clear (state->read_secret, sizeof (state->read_secret));
  SocketCrypto_secure_clear (state->next_read_secret,
                             sizeof (state->next_read_secret));


  memset (state, 0, sizeof (*state));
}

SocketQUICCrypto_Result
SocketQUICCrypto_derive_next_secret (const uint8_t *current_secret,
                                     size_t secret_len,
                                     SocketQUIC_AEAD aead,
                                     uint8_t *next_secret)
{
#ifdef SOCKET_HAS_TLS
  if (current_secret == NULL || next_secret == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;


  if (secret_len != aead_params[aead].secret_len)
    return QUIC_CRYPTO_ERROR_SECRET_LEN;


  if (hkdf_expand_label_ex (current_secret,
                            secret_len,
                            aead_params[aead].hash_alg,
                            label_quic_ku,
                            STRLEN_LIT (label_quic_ku),
                            NULL,
                            0,
                            next_secret,
                            secret_len)
      < 0)
    return QUIC_CRYPTO_ERROR_HKDF;

  return QUIC_CRYPTO_OK;

#else
  (void)current_secret;
  (void)secret_len;
  (void)aead;
  (void)next_secret;
  return QUIC_CRYPTO_ERROR_NO_TLS;
#endif
}


static SocketQUICCrypto_Result
precompute_next_read_keys (SocketQUICKeyUpdate_T *state)
{
  SocketQUICCrypto_Result result;


  result = SocketQUICCrypto_derive_next_secret (state->read_secret,
                                                state->read_secret_len,
                                                state->aead,
                                                state->next_read_secret);
  if (result != QUIC_CRYPTO_OK)
    return result;


  result = SocketQUICCrypto_derive_packet_keys (state->next_read_secret,
                                                state->read_secret_len,
                                                state->aead,
                                                &state->next_read_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketCrypto_secure_clear (state->next_read_secret,
                                 sizeof (state->next_read_secret));
      return result;
    }

  state->next_read_keys_valid = 1;
  return QUIC_CRYPTO_OK;
}


static void
save_prev_read_keys (SocketQUICKeyUpdate_T *state)
{
  SocketQUICPacketKeys_clear (&state->prev_read_keys);
  memcpy (&state->prev_read_keys, &state->read_keys, sizeof (state->read_keys));
  state->prev_read_keys_valid = 1;
}


static void
commit_secret (uint8_t *dest,
               size_t dest_size,
               const uint8_t *src,
               size_t src_len)
{
  SocketCrypto_secure_clear (dest, dest_size);
  memcpy (dest, src, src_len);
}


static void
commit_keys_preserving_hp (SocketQUICPacketKeys_T *dest,
                           const SocketQUICPacketKeys_T *src)
{
  memcpy (dest->key, src->key, src->key_len);
  memcpy (dest->iv, src->iv, QUIC_PACKET_IV_LEN);
  dest->key_len = src->key_len;
}


static SocketQUICCrypto_Result
derive_key_generation (const uint8_t *current_secret,
                       size_t secret_len,
                       SocketQUIC_AEAD aead,
                       uint8_t *next_secret,
                       SocketQUICPacketKeys_T *next_keys)
{
  SocketQUICCrypto_Result result;

  result = SocketQUICCrypto_derive_next_secret (
      current_secret, secret_len, aead, next_secret);
  if (result != QUIC_CRYPTO_OK)
    return result;

  result = SocketQUICCrypto_derive_packet_keys (
      next_secret, secret_len, aead, next_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketCrypto_secure_clear (next_secret, secret_len);
      return result;
    }

  return QUIC_CRYPTO_OK;
}


static void
reset_key_update_state (SocketQUICKeyUpdate_T *state, int new_phase)
{
  state->key_phase = new_phase;
  state->generation++;
  state->packets_encrypted = 0;
  state->lowest_pn_current_phase = UINT64_MAX;
  state->update_permitted = 0;
}


static void
clear_temp_secrets (uint8_t *s1, uint8_t *s2, uint8_t *s3, size_t size)
{
  if (s1)
    SocketCrypto_secure_clear (s1, size);
  if (s2)
    SocketCrypto_secure_clear (s2, size);
  if (s3)
    SocketCrypto_secure_clear (s3, size);
}


static void
clear_temp_keys (SocketQUICPacketKeys_T *k1,
                 SocketQUICPacketKeys_T *k2,
                 SocketQUICPacketKeys_T *k3)
{
  if (k1)
    SocketQUICPacketKeys_clear (k1);
  if (k2)
    SocketQUICPacketKeys_clear (k2);
  if (k3)
    SocketQUICPacketKeys_clear (k3);
}


static void
copy_precomputed_read (const SocketQUICKeyUpdate_T *state,
                       uint8_t *new_read_secret,
                       SocketQUICPacketKeys_T *new_keys)
{
  memcpy (new_read_secret, state->next_read_secret, state->read_secret_len);
  memcpy (new_keys, &state->next_read_keys, sizeof (*new_keys));
}

SocketQUICCrypto_Result
SocketQUICKeyUpdate_set_initial_keys (SocketQUICKeyUpdate_T *state,
                                      const uint8_t *write_secret,
                                      const uint8_t *read_secret,
                                      size_t secret_len,
                                      SocketQUIC_AEAD aead)
{
  SocketQUICCrypto_Result result;

  if (state == NULL || write_secret == NULL || read_secret == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (aead >= QUIC_AEAD_COUNT)
    return QUIC_CRYPTO_ERROR_AEAD;

  if (secret_len != aead_params[aead].secret_len)
    return QUIC_CRYPTO_ERROR_SECRET_LEN;


  SocketQUICKeyUpdate_init (state);
  state->aead = aead;
  state->write_secret_len = secret_len;
  state->read_secret_len = secret_len;


  memcpy (state->write_secret, write_secret, secret_len);
  memcpy (state->read_secret, read_secret, secret_len);


  result = SocketQUICCrypto_derive_packet_keys (
      write_secret, secret_len, aead, &state->write_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_clear (state);
      return result;
    }


  result = SocketQUICCrypto_derive_packet_keys (
      read_secret, secret_len, aead, &state->read_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_clear (state);
      return result;
    }


  result = precompute_next_read_keys (state);
  if (result != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_clear (state);
      return result;
    }


  state->key_phase = 0;
  state->generation = 0;
  state->update_permitted = 0;
  state->initialized = 1;

  return QUIC_CRYPTO_OK;
}

int
SocketQUICKeyUpdate_can_initiate (const SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return 0;


  return state->update_permitted;
}

SocketQUICCrypto_Result
SocketQUICKeyUpdate_initiate (SocketQUICKeyUpdate_T *state)
{
  SocketQUICCrypto_Result result;
  uint8_t new_write_secret[QUIC_SECRET_MAX_LEN];
  uint8_t new_read_secret[QUIC_SECRET_MAX_LEN];
  uint8_t next_read_secret[QUIC_SECRET_MAX_LEN];
  SocketQUICPacketKeys_T new_write_keys;
  SocketQUICPacketKeys_T new_read_keys;
  SocketQUICPacketKeys_T next_read_keys;

  if (state == NULL)
    return QUIC_CRYPTO_ERROR_NULL;
  if (!state->initialized)
    return QUIC_CRYPTO_ERROR_INPUT;


  result = derive_key_generation (state->write_secret,
                                  state->write_secret_len,
                                  state->aead,
                                  new_write_secret,
                                  &new_write_keys);
  if (result != QUIC_CRYPTO_OK)
    return result;

  result = derive_key_generation (state->read_secret,
                                  state->read_secret_len,
                                  state->aead,
                                  new_read_secret,
                                  &new_read_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      clear_temp_secrets (new_write_secret, NULL, NULL, QUIC_SECRET_MAX_LEN);
      clear_temp_keys (&new_write_keys, NULL, NULL);
      return result;
    }

  result = derive_key_generation (new_read_secret,
                                  state->read_secret_len,
                                  state->aead,
                                  next_read_secret,
                                  &next_read_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      clear_temp_secrets (
          new_write_secret, new_read_secret, NULL, QUIC_SECRET_MAX_LEN);
      clear_temp_keys (&new_write_keys, &new_read_keys, NULL);
      return result;
    }


  save_prev_read_keys (state);

  commit_secret (state->write_secret,
                 sizeof (state->write_secret),
                 new_write_secret,
                 state->write_secret_len);
  commit_keys_preserving_hp (&state->write_keys, &new_write_keys);

  commit_secret (state->read_secret,
                 sizeof (state->read_secret),
                 new_read_secret,
                 state->read_secret_len);
  commit_keys_preserving_hp (&state->read_keys, &new_read_keys);

  commit_secret (state->next_read_secret,
                 sizeof (state->next_read_secret),
                 next_read_secret,
                 state->read_secret_len);
  commit_keys_preserving_hp (&state->next_read_keys, &next_read_keys);
  state->next_read_keys_valid = 1;

  reset_key_update_state (state, state->key_phase ? 0 : 1);

  clear_temp_secrets (
      new_write_secret, new_read_secret, next_read_secret, QUIC_SECRET_MAX_LEN);
  return QUIC_CRYPTO_OK;
}

SocketQUICCrypto_Result
SocketQUICKeyUpdate_process_received (SocketQUICKeyUpdate_T *state,
                                      int received_phase)
{
  SocketQUICCrypto_Result result;
  uint8_t new_read_secret[QUIC_SECRET_MAX_LEN];
  uint8_t new_write_secret[QUIC_SECRET_MAX_LEN];
  uint8_t next_read_secret[QUIC_SECRET_MAX_LEN];
  SocketQUICPacketKeys_T new_read_keys;
  SocketQUICPacketKeys_T new_write_keys;
  SocketQUICPacketKeys_T next_read_keys;
  int used_precomputed = 0;

  if (state == NULL)
    return QUIC_CRYPTO_ERROR_NULL;
  if (!state->initialized)
    return QUIC_CRYPTO_ERROR_INPUT;

  received_phase = received_phase ? 1 : 0;
  if (received_phase == state->key_phase)
    return QUIC_CRYPTO_OK;


  if (state->next_read_keys_valid)
    {
      copy_precomputed_read (state, new_read_secret, &new_read_keys);
      used_precomputed = 1;
    }
  else
    {
      result = derive_key_generation (state->read_secret,
                                      state->read_secret_len,
                                      state->aead,
                                      new_read_secret,
                                      &new_read_keys);
      if (result != QUIC_CRYPTO_OK)
        return result;
    }

  result = derive_key_generation (state->write_secret,
                                  state->write_secret_len,
                                  state->aead,
                                  new_write_secret,
                                  &new_write_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      if (!used_precomputed)
        {
          clear_temp_secrets (new_read_secret, NULL, NULL, QUIC_SECRET_MAX_LEN);
          clear_temp_keys (&new_read_keys, NULL, NULL);
        }
      return result;
    }

  result = derive_key_generation (new_read_secret,
                                  state->read_secret_len,
                                  state->aead,
                                  next_read_secret,
                                  &next_read_keys);
  if (result != QUIC_CRYPTO_OK)
    {
      if (!used_precomputed)
        {
          clear_temp_secrets (new_read_secret, NULL, NULL, QUIC_SECRET_MAX_LEN);
          clear_temp_keys (&new_read_keys, NULL, NULL);
        }
      clear_temp_secrets (new_write_secret, NULL, NULL, QUIC_SECRET_MAX_LEN);
      clear_temp_keys (&new_write_keys, NULL, NULL);
      return result;
    }


  save_prev_read_keys (state);

  commit_secret (state->read_secret,
                 sizeof (state->read_secret),
                 new_read_secret,
                 state->read_secret_len);
  commit_keys_preserving_hp (&state->read_keys, &new_read_keys);

  commit_secret (state->write_secret,
                 sizeof (state->write_secret),
                 new_write_secret,
                 state->write_secret_len);
  commit_keys_preserving_hp (&state->write_keys, &new_write_keys);

  commit_secret (state->next_read_secret,
                 sizeof (state->next_read_secret),
                 next_read_secret,
                 state->read_secret_len);
  commit_keys_preserving_hp (&state->next_read_keys, &next_read_keys);
  state->next_read_keys_valid = 1;

  reset_key_update_state (state, received_phase);

  clear_temp_secrets (
      new_read_secret, new_write_secret, next_read_secret, QUIC_SECRET_MAX_LEN);
  return QUIC_CRYPTO_OK;
}

SocketQUICCrypto_Result
SocketQUICKeyUpdate_get_read_keys (const SocketQUICKeyUpdate_T *state,
                                   int received_phase,
                                   uint64_t packet_number,
                                   const SocketQUICPacketKeys_T **keys)
{
  if (state == NULL || keys == NULL)
    return QUIC_CRYPTO_ERROR_NULL;

  if (!state->initialized)
    return QUIC_CRYPTO_ERROR_INPUT;


  received_phase = received_phase ? 1 : 0;

  if (received_phase == state->key_phase)
    {
      if (state->prev_read_keys_valid
          && state->lowest_pn_current_phase != UINT64_MAX
          && packet_number < state->lowest_pn_current_phase)
        {
          *keys = &state->prev_read_keys;
        }
      else
        {
          *keys = &state->read_keys;
        }
    }
  else
    {
      if (state->next_read_keys_valid)
        {
          *keys = &state->next_read_keys;
        }
      else if (state->prev_read_keys_valid)
        {
          *keys = &state->prev_read_keys;
        }
      else
        {
          return QUIC_CRYPTO_ERROR_INPUT;
        }
    }

  return QUIC_CRYPTO_OK;
}

void
SocketQUICKeyUpdate_on_packet_sent (SocketQUICKeyUpdate_T *state,
                                    uint64_t packet_number)
{
  if (state == NULL || !state->initialized)
    return;

  if (packet_number < state->lowest_pn_current_phase)
    state->lowest_pn_current_phase = packet_number;
}

void
SocketQUICKeyUpdate_on_ack_received (SocketQUICKeyUpdate_T *state,
                                     uint64_t acked_pn)
{
  if (state == NULL || !state->initialized)
    return;

  if (acked_pn > state->highest_acked_pn)
    state->highest_acked_pn = acked_pn;


  if (state->lowest_pn_current_phase != UINT64_MAX
      && acked_pn >= state->lowest_pn_current_phase)
    {
      state->update_permitted = 1;
    }
}

void
SocketQUICKeyUpdate_on_encrypt (SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return;

  state->packets_encrypted++;
}

void
SocketQUICKeyUpdate_on_decrypt (SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return;

  state->packets_decrypted++;
}

void
SocketQUICKeyUpdate_on_decrypt_failure (SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return;

  state->decryption_failures++;
}

uint64_t
SocketQUICCrypto_get_confidentiality_limit (SocketQUIC_AEAD aead)
{
  switch (aead)
    {
    case QUIC_AEAD_AES_128_GCM:
    case QUIC_AEAD_AES_256_GCM:
      return QUIC_AEAD_AES_GCM_CONFIDENTIALITY_LIMIT;

    case QUIC_AEAD_CHACHA20_POLY1305:

      return UINT64_MAX;

    default:
      return 0;
    }
}

uint64_t
SocketQUICCrypto_get_integrity_limit (SocketQUIC_AEAD aead)
{
  switch (aead)
    {
    case QUIC_AEAD_AES_128_GCM:
    case QUIC_AEAD_AES_256_GCM:
      return QUIC_AEAD_AES_GCM_INTEGRITY_LIMIT;

    case QUIC_AEAD_CHACHA20_POLY1305:
      return QUIC_AEAD_CHACHA20_INTEGRITY_LIMIT;

    default:
      return 0;
    }
}

int
SocketQUICKeyUpdate_confidentiality_limit_reached (
    const SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return 0;

  uint64_t limit = SocketQUICCrypto_get_confidentiality_limit (state->aead);


  return state->packets_encrypted >= (limit * 9 / 10);
}

int
SocketQUICKeyUpdate_integrity_limit_exceeded (
    const SocketQUICKeyUpdate_T *state)
{
  if (state == NULL || !state->initialized)
    return 0;

  uint64_t limit = SocketQUICCrypto_get_integrity_limit (state->aead);

  return state->decryption_failures >= limit;
}
