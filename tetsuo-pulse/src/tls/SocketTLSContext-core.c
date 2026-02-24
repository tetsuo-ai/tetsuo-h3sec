/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if SOCKET_HAS_TLS

#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"
#include "core/HashTable.h"
#include "tls/SocketTLS-private.h"
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define T SocketTLSContext_T

SOCKET_DECLARE_MODULE_EXCEPTION (SocketTLSContext);


int tls_context_exdata_idx = -1;
static pthread_once_t exdata_init_once = PTHREAD_ONCE_INIT;


#define SSL_CTX_CONFIGURE(ssl_ctx, call, error_msg) \
  do                                                \
    {                                               \
      if ((call) != 1)                              \
        {                                           \
          SSL_CTX_free (ssl_ctx);                   \
          ctx_raise_openssl_error (error_msg);      \
        }                                           \
    }                                               \
  while (0)


static void
init_exdata_idx (void)
{
  tls_context_exdata_idx
      = SSL_CTX_get_ex_new_index (0, "SocketTLSContext", NULL, NULL, NULL);
}


static void
raise_system_error (const char *context)
{
  SOCKET_ERROR_MSG (
      "%s: %s (errno=%d)", context, Socket_safe_strerror (errno), errno);
  RAISE_CTX_ERROR (SocketTLS_Failed);
}


void
ctx_raise_openssl_error (const char *context)
{
  unsigned long err;
  char err_str[SOCKET_TLS_OPENSSL_ERRSTR_BUFSIZE];


  err = ERR_get_error ();

  if (err != 0)
    {
      ERR_error_string_n (err, err_str, sizeof (err_str));
      SOCKET_ERROR_MSG ("%s: %s", context, err_str);
    }
  else
    {
      SOCKET_ERROR_MSG ("%s: Unknown TLS error (no OpenSSL error code)",
                        context);
    }


  ERR_clear_error ();
  RAISE_CTX_ERROR (SocketTLS_Failed);
}

typedef void (*TLSContextSetupFunc) (T ctx, void *user_data);


static void
init_sni_certs (TLSContextSNICerts *sni)
{
  sni->hostnames = NULL;
  sni->cert_files = NULL;
  sni->key_files = NULL;
  sni->chains = NULL;
  sni->pkeys = NULL;
  sni->count = 0;
  sni->capacity = 0;
}


static void
init_alpn (TLSContextALPN *alpn)
{
  alpn->protocols = NULL;
  alpn->count = 0;
  alpn->selected = NULL;
  alpn->callback = NULL;
  alpn->callback_user_data = NULL;
}


static void
init_stats_mutex (T ctx)
{
  if (pthread_mutex_init (&ctx->stats_mutex, NULL) != 0)
    raise_system_error ("Failed to initialize stats mutex");
}


static void
init_crl_mutex (T ctx)
{
  pthread_mutexattr_t attr;

  if (pthread_mutexattr_init (&attr) != 0)
    raise_system_error ("Failed to initialize CRL mutex attr");

  if (pthread_mutexattr_settype (&attr, PTHREAD_MUTEX_RECURSIVE) != 0)
    {
      pthread_mutexattr_destroy (&attr);
      raise_system_error ("Failed to set recursive mutex type");
    }

  if (pthread_mutex_init (&ctx->crl_mutex, &attr) != 0)
    {
      pthread_mutexattr_destroy (&attr);
      raise_system_error ("Failed to initialize CRL mutex");
    }

  pthread_mutexattr_destroy (&attr);
}


static void
configure_tls13_only (SSL_CTX *ssl_ctx)
{
  SSL_CTX_CONFIGURE (
      ssl_ctx,
      SSL_CTX_set_min_proto_version (ssl_ctx, SOCKET_TLS_MIN_VERSION),
      "Failed to set TLS min version");

  SSL_CTX_CONFIGURE (
      ssl_ctx,
      SSL_CTX_set_max_proto_version (ssl_ctx, SOCKET_TLS_MAX_VERSION),
      "Failed to set TLS max version");


  SSL_CTX_CONFIGURE (
      ssl_ctx,
      SSL_CTX_set_ciphersuites (ssl_ctx, SOCKET_TLS13_CIPHERSUITES),
      "Failed to set TLS 1.3 ciphersuites");


  SSL_CTX_CONFIGURE (
      ssl_ctx,
      SSL_CTX_set_cipher_list (ssl_ctx,
                               "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4"),
      "Failed to set TLS 1.2 ciphers");


  SSL_CTX_set_options (ssl_ctx,
                       SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE
                           | SSL_OP_NO_COMPRESSION);


  SSL_CTX_set_verify_depth (ssl_ctx, SOCKET_TLS_MAX_CERT_CHAIN_DEPTH);
}


static T
tls_context_new_with_setup (const SSL_METHOD *method,
                            int is_server,
                            TLSContextSetupFunc setup,
                            void *user_data)
{
  T ctx_local;
  volatile T *ctx_ptr = &ctx_local;

  TRY
  {
    *ctx_ptr = ctx_alloc_and_init (method, is_server);
    if (setup != NULL)
      {
        setup (*ctx_ptr, user_data);
      }
  }
  EXCEPT (SocketTLS_Failed)
  {
    if (*ctx_ptr != NULL)
      {
        SocketTLSContext_free ((T *)ctx_ptr);
      }
    RERAISE;
  }
  END_TRY;

  return *ctx_ptr;
}


static T
alloc_context_struct (SSL_CTX *ssl_ctx)
{
  T ctx = calloc (1, sizeof (*ctx));
  if (!ctx)
    {
      SSL_CTX_free (ssl_ctx);
      raise_system_error ("Failed to allocate context struct (calloc)");
    }

  ctx->arena = Arena_new ();
  if (!ctx->arena)
    {
      free (ctx);
      SSL_CTX_free (ssl_ctx);
      raise_system_error ("Failed to create context arena");
    }

  return ctx;
}


static void
register_exdata (T ctx)
{
  pthread_once (&exdata_init_once, init_exdata_idx);
  if (SSL_CTX_set_ex_data (ctx->ssl_ctx, tls_context_exdata_idx, ctx) != 1)
    {
      ctx_raise_openssl_error ("Failed to set SSL_CTX ex_data for TLS context");
    }
}


static void
init_context_fields (T ctx, int is_server)
{
  ctx->is_server = !!is_server;
  ctx->session_cache_size = SOCKET_TLS_SESSION_CACHE_SIZE;
  init_stats_mutex (ctx);
  init_crl_mutex (ctx);
  init_sni_certs (&ctx->sni_certs);
  init_alpn (&ctx->alpn);
  tls_pinning_init (&ctx->pinning);
}


T
ctx_alloc_and_init (const SSL_METHOD *method, int is_server)
{
  SSL_CTX *ssl_ctx = SSL_CTX_new (method);
  if (!ssl_ctx)
    ctx_raise_openssl_error ("Failed to create SSL_CTX");

  configure_tls13_only (ssl_ctx);

  T ctx = alloc_context_struct (ssl_ctx);
  ctx->ssl_ctx = ssl_ctx;

  register_exdata (ctx);
  init_context_fields (ctx, is_server);

  return ctx;
}


static void
free_sni_arrays (T ctx)
{
  free (ctx->sni_certs.hostnames);
  free (ctx->sni_certs.cert_files);
  free (ctx->sni_certs.key_files);
}


static void
free_sni_chain (STACK_OF (X509) * chain)
{
  if (chain)
    sk_X509_pop_free (chain, X509_free);
}


static void
free_sni_objects (T ctx)
{
  if (ctx->sni_certs.chains)
    {
      for (size_t i = 0; i < ctx->sni_certs.count; ++i)
        free_sni_chain (ctx->sni_certs.chains[i]);
      free (ctx->sni_certs.chains);
    }

  if (ctx->sni_certs.pkeys)
    {
      for (size_t i = 0; i < ctx->sni_certs.count; ++i)
        {
          if (ctx->sni_certs.pkeys[i])
            tls_secure_free_pkey (ctx->sni_certs.pkeys[i]);
        }
      free (ctx->sni_certs.pkeys);
    }
}


static void
secure_clear_sensitive_data (T ctx)
{
  OPENSSL_cleanse (ctx->ticket_key, SOCKET_TLS_TICKET_KEY_LEN);
  ctx->tickets_enabled = 0;

  if (ctx->pinning.pins && ctx->pinning.count > 0)
    {
      SocketCrypto_secure_clear (ctx->pinning.pins,
                                 ctx->pinning.count * sizeof (TLSCertPin));
    }
  pthread_mutex_destroy (&ctx->pinning.lock);
}


static void
destroy_context_mutexes (T ctx)
{
  pthread_mutex_destroy (&ctx->stats_mutex);
  pthread_mutex_destroy (&ctx->crl_mutex);
}

SocketTLSContext_T
tls_context_get_from_ssl_ctx (SSL_CTX *ssl_ctx)
{
  if (!ssl_ctx)
    return NULL;
  return (T)SSL_CTX_get_ex_data (ssl_ctx, tls_context_exdata_idx);
}

SocketTLSContext_T
tls_context_get_from_ssl (const SSL *ssl)
{
  if (!ssl)
    return NULL;
  SSL_CTX *ssl_ctx = SSL_get_SSL_CTX ((SSL *)ssl);
  return tls_context_get_from_ssl_ctx (ssl_ctx);
}


static int
try_load_user_ca (T ctx, const char *ca_file)
{
  TRY
  {
    SocketTLSContext_load_ca (ctx, ca_file);
    SOCKET_LOG_INFO_MSG ("Loaded user-provided CA '%s' for client context %p",
                         ca_file,
                         (void *)ctx);
    RETURN 1;
  }
  EXCEPT (SocketTLS_Failed)
  {
    SOCKET_LOG_WARN_MSG ("Failed to load user-provided CA '%s' for client "
                         "context %p - attempting system CA fallback",
                         ca_file,
                         (void *)ctx);
    RETURN 0;
  }
  END_TRY;

  return 0;
}


static int
try_load_system_ca (T ctx)
{
  if (SSL_CTX_set_default_verify_paths (ctx->ssl_ctx) == 1)
    {
      SOCKET_LOG_INFO_MSG (
          "Loaded system default CAs as fallback for client context %p",
          (void *)ctx);
      return 1;
    }
  return 0;
}


static void
handle_no_trusted_ca (T *ctx_ptr, int user_ca_provided)
{
  if (user_ca_provided)
    {
      SocketTLSContext_free (ctx_ptr);
      ctx_raise_openssl_error (
          "Both user CA and system fallback failed - cannot establish "
          "trusted verification");
    }
  else
    {
      SOCKET_LOG_WARN_MSG (
          "Client context %p created with no trusted CAs (user CA "
          "absent and system unavailable) - peer verification enabled "
          "but handshakes will likely fail (high MITM risk!)",
          (void *)*ctx_ptr);
    }
}


static void
apply_custom_protocol_config (T ctx, const SocketTLSConfig_T *config)
{
  if (config->min_version != SOCKET_TLS_MIN_VERSION)
    SocketTLSContext_set_min_protocol (ctx, config->min_version);

  if (config->max_version != SOCKET_TLS_MAX_VERSION)
    SocketTLSContext_set_max_protocol (ctx, config->max_version);
}

T
SocketTLSContext_new (const SocketTLSConfig_T *config)
{
  SocketTLSConfig_T default_config;
  SocketTLSConfig_T local_config;
  T ctx;


  if (config)
    local_config = *config;
  else
    {
      SocketTLS_config_defaults (&default_config);
      local_config = default_config;
    }

  ctx = ctx_alloc_and_init (TLS_client_method (), 0);

  TRY
  {
    apply_custom_protocol_config (ctx, &local_config);
  }
  EXCEPT (SocketTLS_Failed)
  {
    SocketTLSContext_free (&ctx);
    RERAISE;
  }
  END_TRY;

  return ctx;
}


struct ServerSetupData
{
  const char *cert_file;
  const char *key_file;
  const char *ca_file;
};

static void
setup_new_server (T ctx, void *data)
{
  struct ServerSetupData *setup_data = (struct ServerSetupData *)data;

  SocketTLSContext_load_certificate (
      ctx, setup_data->cert_file, setup_data->key_file);
  if (setup_data->ca_file != NULL)
    {
      SocketTLSContext_load_ca (ctx, setup_data->ca_file);
    }
}

T
SocketTLSContext_new_server (const char *cert_file,
                             const char *key_file,
                             const char *ca_file)
{
  assert (cert_file);
  assert (key_file);

  struct ServerSetupData setup_data = { cert_file, key_file, ca_file };

  return tls_context_new_with_setup (
      TLS_server_method (), 1, setup_new_server, &setup_data);
}

T
SocketTLSContext_new_client (const char *ca_file)
{
  T ctx = ctx_alloc_and_init (TLS_client_method (), 0);
  int has_trusted_ca = 0;

  SocketTLSContext_set_verify_mode (ctx, TLS_VERIFY_PEER);

  if (ca_file)
    has_trusted_ca = try_load_user_ca (ctx, ca_file);

  if (!has_trusted_ca)
    has_trusted_ca = try_load_system_ca (ctx);

  if (!has_trusted_ca)
    handle_no_trusted_ca (&ctx, ca_file != NULL);

  return ctx;
}


static void
free_sharded_session_cache (T ctx)
{
  if (!ctx->sharded_enabled)
    return;

  for (size_t i = 0; i < ctx->sharded_session_cache.num_shards; i++)
    {
      TLSSessionShard_T *shard = &ctx->sharded_session_cache.shards[i];
      if (shard->session_table)
        HashTable_free (&shard->session_table);
      pthread_mutex_destroy (&shard->mutex);
    }

  ctx->sharded_enabled = 0;
}

void
SocketTLSContext_free (T *ctx)
{
  assert (ctx);

  if (!*ctx)
    return;

  T c = *ctx;

  if (c->ssl_ctx)
    {
      SSL_CTX_free (c->ssl_ctx);
      c->ssl_ctx = NULL;
    }

  secure_clear_sensitive_data (c);
  free_sharded_session_cache (c);

  if (c->arena)
    Arena_dispose (&c->arena);

  free_sni_arrays (c);
  free_sni_objects (c);
  destroy_context_mutexes (c);

  free (c);
  *ctx = NULL;
}

void *
SocketTLSContext_get_ssl_ctx (T ctx)
{
  assert (ctx);
  return (void *)ctx->ssl_ctx;
}

int
SocketTLSContext_is_server (T ctx)
{
  assert (ctx);
  return ctx->is_server;
}

#undef T

#endif
