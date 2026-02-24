/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if SOCKET_HAS_TLS

#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>

#include "core/Arena.h"
#include "core/SocketMetrics.h"
#include "core/SocketUtil.h"
#include "core/HashTable.h"
#include "socket/Socket.h"
#include "tls/SocketTLS-private.h"
#include "tls/SocketTLSContext.h"


SOCKET_DECLARE_MODULE_EXCEPTION (SocketTLS);


#define SOCKET_TLS_SHARDED_BUCKET_COUNT 64
#define SOCKET_TLS_SHARDED_MIN_SHARDS 2
#define SOCKET_TLS_SHARDED_MAX_SHARDS 256
#define TLS_SESSION_ID_MAX_SIZE 32


static int tls_ctx_ex_data_index = -1;
static pthread_once_t tls_ctx_ex_data_once = PTHREAD_ONCE_INIT;


static int tls_early_data_ex_data_index = -1;
static pthread_once_t tls_early_data_ex_data_once = PTHREAD_ONCE_INIT;
static const char tls_early_data_accept_marker = 1;
static const char tls_early_data_reject_marker = 0;


static void
init_ex_data_index (void)
{
  tls_ctx_ex_data_index = SSL_CTX_get_ex_new_index (0, NULL, NULL, NULL, NULL);
}

static void
init_early_data_ex_data_index (void)
{
  tls_early_data_ex_data_index = SSL_get_ex_new_index (
      0, "tls early data replay decision", NULL, NULL, NULL);
}


static void
ensure_ex_data_index (void)
{
  pthread_once (&tls_ctx_ex_data_once, init_ex_data_index);
}

static int
tls_get_early_data_ex_data_index (void)
{
  pthread_once (&tls_early_data_ex_data_once, init_early_data_ex_data_index);
  return tls_early_data_ex_data_index;
}

static int
tls_get_early_data_replay_decision (SSL *ssl, int *is_set)
{
  *is_set = 0;

  int idx = tls_get_early_data_ex_data_index ();
  if (idx < 0)
    {
      return 1;
    }

  void *ptr = SSL_get_ex_data (ssl, idx);
  if (ptr == (void *)&tls_early_data_accept_marker)
    {
      *is_set = 1;
      return 1;
    }
  if (ptr == (void *)&tls_early_data_reject_marker)
    {
      *is_set = 1;
      return 0;
    }

  return 1;
}

static void
tls_set_early_data_replay_decision (SSL *ssl, int allow)
{
  int idx = tls_get_early_data_ex_data_index ();
  if (idx < 0)
    return;

  void *ptr = allow ? (void *)&tls_early_data_accept_marker
                    : (void *)&tls_early_data_reject_marker;
  if (SSL_set_ex_data (ssl, idx, ptr) != 1)
    SOCKET_LOG_WARN_MSG ("Failed to set SSL ex_data for early data decision");
}

static int
tls_compute_early_data_replay_allowed (SocketTLSContext_T ctx, SSL *ssl)
{
  if (!ctx || !ssl || !ctx->is_server)
    return 1;

  SSL_SESSION *sess = SSL_get0_session (ssl);
  if (!sess)
    sess = SSL_get_session (ssl);

  if (!sess)
    {
      if (ctx->early_data_replay_required)
        SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_REPLAY_REJECTED);
      return ctx->early_data_replay_required ? 0 : 1;
    }

  unsigned int id_len = 0;
  const unsigned char *id = SSL_SESSION_get_id (sess, &id_len);
  if (!id || id_len == 0)
    {
      if (ctx->early_data_replay_required)
        SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_REPLAY_REJECTED);
      return ctx->early_data_replay_required ? 0 : 1;
    }

  return SocketTLSContext_check_early_data_replay (ctx, id, (size_t)id_len);
}

static int
tls_allow_early_data_cb (SSL *ssl, void *arg)
{
  SocketTLSContext_T ctx = (SocketTLSContext_T)arg;
  if (!ctx || !ssl)
    return 0;

  int is_set = 0;
  int decision = tls_get_early_data_replay_decision (ssl, &is_set);
  if (!is_set)
    {
      decision = tls_compute_early_data_replay_allowed (ctx, ssl);
      tls_set_early_data_replay_decision (ssl, decision);
    }

  if (!decision)
    (void)SSL_set_max_early_data (ssl, 0);

  return decision ? 1 : 0;
}


#ifdef __linux__
#define SOCKET_HAS_QUICKACK 1
#else
#define SOCKET_HAS_QUICKACK 0
#endif

#if SOCKET_HAS_QUICKACK


static void
set_tcp_quickack (int fd)
{
  int optval = 1;

  if (setsockopt (fd, IPPROTO_TCP, TCP_QUICKACK, &optval, sizeof (optval)) < 0)
    {
      SOCKET_LOG_DEBUG_MSG (
          "TCP_QUICKACK failed for fd=%d (errno=%d)", fd, errno);
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG (
          "TCP_QUICKACK enabled for handshake optimization on fd=%d", fd);
    }
}
#endif


int
SocketTLS_optimize_handshake (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    {
      errno = EINVAL;
      return -1;
    }

  int fd = SocketBase_fd (socket->base);
  if (fd < 0)
    {
      errno = EBADF;
      return -1;
    }


  TRY
  {
    Socket_setnodelay (socket, 1);
  }
  EXCEPT (Socket_Failed)
  {
    SOCKET_LOG_DEBUG_MSG (
        "TCP_NODELAY failed for fd=%d (may be non-TCP socket)", fd);
  }
  END_TRY;
#if SOCKET_HAS_QUICKACK
  set_tcp_quickack (fd);
#endif

  return 0;
}


int
SocketTLS_restore_tcp_defaults (Socket_T socket)
{
  int optval = 0;

  assert (socket);

  int fd = SocketBase_fd (socket->base);
  if (fd < 0)
    {
      errno = EBADF;
      return -1;
    }


  if (setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &optval, sizeof (optval)) < 0)
    {
      SOCKET_LOG_DEBUG_MSG ("Failed to disable TCP_NODELAY for fd=%d", fd);
    }


  return 0;
}


void
SocketTLSContext_enable_early_data (SocketTLSContext_T ctx,
                                    uint32_t max_early_data)
{
  assert (ctx);
  assert (ctx->ssl_ctx);


  uint32_t early_data_size = max_early_data > 0
                                 ? max_early_data
                                 : SOCKET_TLS_DEFAULT_EARLY_DATA_SIZE;


  if (ctx->is_server)
    {
      if (SSL_CTX_set_max_early_data (ctx->ssl_ctx, early_data_size) != 1)
        {
          ctx_raise_openssl_error ("Failed to set max early data");
        }


      ctx->early_data_replay_required = 1;


      SSL_CTX_set_allow_early_data_cb (
          ctx->ssl_ctx, tls_allow_early_data_cb, ctx);

      SOCKET_LOG_DEBUG_MSG ("Enabled 0-RTT early data on server context "
                            "(max=%u bytes, replay protection REQUIRED)",
                            early_data_size);
    }
  else
    {
      SSL_CTX_set_options (ctx->ssl_ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
      SOCKET_LOG_DEBUG_MSG ("Enabled 0-RTT early data on client context");
    }
}


void
SocketTLSContext_disable_early_data (SocketTLSContext_T ctx)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  if (ctx->is_server)
    {
      SSL_CTX_set_max_early_data (ctx->ssl_ctx, 0);
      SSL_CTX_set_allow_early_data_cb (ctx->ssl_ctx, NULL, NULL);
    }

  SOCKET_LOG_DEBUG_MSG ("Disabled 0-RTT early data on context");
}


int
SocketTLS_write_early_data (Socket_T socket,
                            const void *buf,
                            size_t len,
                            size_t *written)
{
  assert (socket);
  assert (buf || len == 0);
  assert (written);

  *written = 0;

  if (!socket->tls_enabled)
    {
      errno = EINVAL;
      return -1;
    }

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    {
      errno = EINVAL;
      return -1;
    }


  int early_status = SSL_get_early_data_status (ssl);
  if (early_status == SSL_EARLY_DATA_REJECTED)
    {
      SOCKET_LOG_DEBUG_MSG ("Early data rejected by server for fd=%d",
                            SocketBase_fd (socket->base));
      errno = EAGAIN;
      return 0;
    }

  size_t bytes_written = 0;
  int result = SSL_write_early_data (ssl, buf, len, &bytes_written);

  if (result > 0)
    {
      *written = bytes_written;
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_SENT);
      SOCKET_LOG_DEBUG_MSG ("Wrote %zu bytes of early data for fd=%d",
                            bytes_written,
                            SocketBase_fd (socket->base));
      return 1;
    }

  int ssl_error = SSL_get_error (ssl, result);
  switch (ssl_error)
    {
    case SSL_ERROR_WANT_WRITE:
    case SSL_ERROR_WANT_READ:
      errno = EAGAIN;
      return 0;

    default:

      if (SSL_get_early_data_status (ssl) == SSL_EARLY_DATA_REJECTED)
        {
          SOCKET_LOG_DEBUG_MSG ("Early data rejected during write for fd=%d",
                                SocketBase_fd (socket->base));
          errno = EAGAIN;
          return 0;
        }
      tls_format_openssl_error ("Early data write failed");
      RAISE_TLS_ERROR (SocketTLS_Failed);
    }

  return -1;
}


int
SocketTLS_read_early_data (Socket_T socket,
                           void *buf,
                           size_t len,
                           size_t *readbytes)
{
  assert (socket);
  assert (buf);
  assert (readbytes);

  *readbytes = 0;

  if (!socket->tls_enabled)
    {
      errno = EINVAL;
      return -1;
    }

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    {
      errno = EINVAL;
      return -1;
    }

  SocketTLSContext_T ctx = (SocketTLSContext_T)socket->tls_ctx;
  if (!ctx || !ctx->is_server)
    {
      errno = EINVAL;
      return -1;
    }


  int is_set = 0;
  int allow = tls_get_early_data_replay_decision (ssl, &is_set);
  if (!is_set)
    {
      allow = tls_compute_early_data_replay_allowed (ctx, ssl);
      tls_set_early_data_replay_decision (ssl, allow);
      if (!allow)
        (void)SSL_set_max_early_data (ssl, 0);
    }
  if (!allow)
    return 0;

  size_t bytes_read = 0;
  int result = SSL_read_early_data (ssl, buf, len, &bytes_read);

  switch (result)
    {
    case SSL_READ_EARLY_DATA_SUCCESS:
      *readbytes = bytes_read;
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_RECV);
      SOCKET_LOG_DEBUG_MSG ("Read %zu bytes of early data for fd=%d",
                            bytes_read,
                            SocketBase_fd (socket->base));
      return 1;

    case SSL_READ_EARLY_DATA_FINISH:
      SOCKET_LOG_DEBUG_MSG (
          "Early data finished, handshake continuing for fd=%d",
          SocketBase_fd (socket->base));
      return 0;

    case SSL_READ_EARLY_DATA_ERROR:
      {
        int ssl_error = SSL_get_error (ssl, result);
        if (ssl_error == SSL_ERROR_WANT_READ
            || ssl_error == SSL_ERROR_WANT_WRITE)
          {
            errno = EAGAIN;
            return 0;
          }
        tls_format_openssl_error ("Early data read failed");
        RAISE_TLS_ERROR (SocketTLS_Failed);
      }

      break;

    default:
      errno = EIO;
      return -1;
    }
}


SocketTLS_EarlyDataStatus
SocketTLS_get_early_data_status (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled || !socket->tls_handshake_done)
    {
      return SOCKET_EARLY_DATA_NOT_SENT;
    }

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    {
      return SOCKET_EARLY_DATA_NOT_SENT;
    }

  int status = SSL_get_early_data_status (ssl);
  switch (status)
    {
    case SSL_EARLY_DATA_ACCEPTED:
      return SOCKET_EARLY_DATA_ACCEPTED;
    case SSL_EARLY_DATA_REJECTED:
      return SOCKET_EARLY_DATA_REJECTED;
    default:
      return SOCKET_EARLY_DATA_NOT_SENT;
    }
}


static int
check_tls13_support (SSL *ssl, int fd)
{
  if (SSL_version (ssl) < TLS1_3_VERSION)
    {
      SOCKET_LOG_DEBUG_MSG ("KeyUpdate not available for TLS version 0x%x "
                            "(requires TLS 1.3) on fd=%d",
                            SSL_version (ssl),
                            fd);
      errno = ENOTSUP;
      return 0;
    }
  return 1;
}


static void
perform_key_update (SSL *ssl, Socket_T socket, int request_peer_update)
{
  int update_type = request_peer_update ? SSL_KEY_UPDATE_REQUESTED
                                        : SSL_KEY_UPDATE_NOT_REQUESTED;

  if (SSL_key_update (ssl, update_type) != 1)
    {
      tls_format_openssl_error ("SSL_key_update failed");
      RAISE_TLS_ERROR (SocketTLS_Failed);
    }

  socket->tls_key_update_count++;
  SocketMetrics_counter_inc (SOCKET_CTR_TLS_KEY_UPDATES);

  SOCKET_LOG_DEBUG_MSG ("KeyUpdate %s queued for fd=%d (total updates: %d)",
                        request_peer_update ? "with peer request"
                                            : "local only",
                        SocketBase_fd (socket->base),
                        socket->tls_key_update_count);
}


int
SocketTLS_request_key_update (Socket_T socket, int request_peer_update)
{
  assert (socket);

  if (!socket->tls_enabled || !socket->tls_handshake_done)
    {
      errno = EINVAL;
      return 0;
    }

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    {
      errno = EINVAL;
      return -1;
    }

  if (!check_tls13_support (ssl, SocketBase_fd (socket->base)))
    return 0;

  perform_key_update (ssl, socket, request_peer_update);
  return 1;
}


int
SocketTLS_get_key_update_count (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    return 0;

  return socket->tls_key_update_count;
}


typedef struct SessionEntry
{
  unsigned char session_id[TLS_SESSION_ID_MAX_SIZE];
  SSL_SESSION *session;
  struct SessionEntry *next;
} SessionEntry;


static unsigned
sharded_session_hash (const void *key, unsigned seed, unsigned table_size)
{
  uintptr_t h = (uintptr_t)key ^ seed;
  return (unsigned)(h % table_size);
}

static int
sharded_session_compare (const void *entry, const void *key)
{
  return memcmp (entry, key, TLS_SESSION_ID_MAX_SIZE);
}

static void **
sharded_session_next_ptr (void *entry)
{
  return (void **)&((SessionEntry *)entry)->next;
}


static const HashTable_Config sharded_session_config
    = { .bucket_count = SOCKET_TLS_SHARDED_BUCKET_COUNT,
        .hash_seed = SOCKET_UTIL_DJB2_SEED,
        .hash = sharded_session_hash,
        .compare = sharded_session_compare,
        .next_ptr = sharded_session_next_ptr };


static size_t
select_shard (TLSSessionCacheSharded_T *cache,
              const unsigned char *session_id,
              size_t id_len)
{
  unsigned hash = socket_util_hash_bytes_prime31 (session_id, id_len, 16);


  return (size_t)((hash * HASH_GOLDEN_RATIO) & cache->shard_mask);
}


static SocketTLSContext_T
get_sharded_context (SSL_CTX *ssl_ctx)
{
  SocketTLSContext_T ctx = SSL_CTX_get_ex_data (ssl_ctx, tls_ctx_ex_data_index);
  if (!ctx || !ctx->sharded_enabled)
    return NULL;
  return ctx;
}


static TLSSessionShard_T *
get_shard_for_session (TLSSessionCacheSharded_T *cache,
                       const unsigned char *id,
                       size_t id_len)
{
  size_t shard_idx = select_shard (cache, id, id_len);
  return &cache->shards[shard_idx];
}


static void
init_session_entry (SessionEntry *entry,
                    const unsigned char *id,
                    unsigned int id_len,
                    SSL_SESSION *sess)
{
  memset (entry->session_id, 0, TLS_SESSION_ID_MAX_SIZE);
  memcpy (entry->session_id,
          id,
          (id_len < TLS_SESSION_ID_MAX_SIZE) ? id_len
                                             : TLS_SESSION_ID_MAX_SIZE);
  entry->session = sess;
  entry->next = NULL;
}


static SSL_SESSION *
sharded_get_session_cb (SSL *ssl,
                        const unsigned char *id,
                        int id_len,
                        int *copy)
{
  SocketTLSContext_T ctx = get_sharded_context (SSL_get_SSL_CTX (ssl));
  if (!ctx)
    return NULL;

  TLSSessionShard_T *shard
      = get_shard_for_session (&ctx->sharded_session_cache, id, (size_t)id_len);

  pthread_mutex_lock (&shard->mutex);
  SessionEntry *entry = HashTable_find (shard->session_table, id, NULL);
  SSL_SESSION *sess = NULL;
  if (entry)
    {
      sess = entry->session;
      shard->hits++;
      *copy = 1;
    }
  else
    {
      shard->misses++;
    }
  pthread_mutex_unlock (&shard->mutex);

  return sess;
}


static int
shard_try_store_session (TLSSessionShard_T *shard,
                         SocketTLSContext_T ctx,
                         const unsigned char *id,
                         unsigned int id_len,
                         SSL_SESSION *sess)
{
  if (shard->current_count >= shard->max_sessions)
    return 0;

  SessionEntry *entry
      = Arena_alloc (ctx->arena, sizeof (SessionEntry), __FILE__, __LINE__);
  if (!entry)
    return 0;

  init_session_entry (entry, id, id_len, sess);
  HashTable_insert (shard->session_table, entry, entry->session_id);
  shard->current_count++;
  shard->stores++;
  return 1;
}


static int
sharded_new_session_cb (SSL *ssl, SSL_SESSION *sess)
{
  SocketTLSContext_T ctx = get_sharded_context (SSL_get_SSL_CTX (ssl));
  if (!ctx)
    return 0;

  unsigned int id_len;
  const unsigned char *id = SSL_SESSION_get_id (sess, &id_len);
  TLSSessionShard_T *shard
      = get_shard_for_session (&ctx->sharded_session_cache, id, id_len);

  pthread_mutex_lock (&shard->mutex);
  int result = shard_try_store_session (shard, ctx, id, id_len, sess);
  pthread_mutex_unlock (&shard->mutex);

  return result;
}


static void
sharded_remove_session_cb (SSL_CTX *ssl_ctx, SSL_SESSION *sess)
{
  SocketTLSContext_T ctx = get_sharded_context (ssl_ctx);
  if (!ctx)
    return;

  unsigned int id_len;
  const unsigned char *id = SSL_SESSION_get_id (sess, &id_len);
  TLSSessionShard_T *shard
      = get_shard_for_session (&ctx->sharded_session_cache, id, id_len);

  pthread_mutex_lock (&shard->mutex);
  void *prev = NULL;
  SessionEntry *entry = HashTable_find (shard->session_table, id, &prev);
  if (entry)
    {
      HashTable_remove (shard->session_table, entry, prev, id);
      if (shard->current_count > 0)
        shard->current_count--;
    }
  pthread_mutex_unlock (&shard->mutex);
}


void
SocketTLSContext_create_sharded_cache (SocketTLSContext_T ctx,
                                       size_t num_shards,
                                       size_t sessions_per_shard,
                                       long timeout_seconds)
{
  assert (ctx);
  assert (ctx->ssl_ctx);


  size_t actual_shards = socket_util_round_up_pow2 (num_shards);
  if (actual_shards < SOCKET_TLS_SHARDED_MIN_SHARDS)
    actual_shards = SOCKET_TLS_SHARDED_MIN_SHARDS;
  if (actual_shards > SOCKET_TLS_SHARDED_MAX_SHARDS)
    actual_shards = SOCKET_TLS_SHARDED_MAX_SHARDS;

  TRY
  {
    ctx->session_cache_enabled = 0;
    ctx->cache_hits = ctx->cache_misses = ctx->cache_stores = 0;


    int mode = ctx->is_server ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_CLIENT;
    SSL_CTX_set_session_cache_mode (ctx->ssl_ctx,
                                    SSL_SESS_CACHE_NO_INTERNAL_STORE | mode);


    ctx->sharded_session_cache.num_shards = actual_shards;
    ctx->sharded_session_cache.shard_mask = actual_shards - 1;
    ctx->sharded_session_cache.shards
        = Arena_calloc (ctx->arena,
                        actual_shards,
                        sizeof (TLSSessionShard_T),
                        __FILE__,
                        __LINE__);


    size_t sessions_per_shard_final
        = sessions_per_shard ? sessions_per_shard
                             : (SOCKET_TLS_SESSION_CACHE_SIZE / actual_shards);

    for (size_t i = 0; i < actual_shards; i++)
      {
        TLSSessionShard_T *shard = &ctx->sharded_session_cache.shards[i];


        shard->session_table
            = HashTable_new (ctx->arena, &sharded_session_config);
        if (!shard->session_table)
          RAISE_TLS_ERROR (SocketTLS_Failed);

        pthread_mutex_init (&shard->mutex, NULL);

        shard->max_sessions = sessions_per_shard_final;
        shard->current_count = 0;
        shard->hits = shard->misses = shard->stores = 0;
      }

    ctx->sharded_enabled = 1;

    ensure_ex_data_index ();
    if (SSL_CTX_set_ex_data (ctx->ssl_ctx, tls_ctx_ex_data_index, ctx) != 1)
      {
        SOCKET_LOG_WARN_MSG (
            "Failed to set SSL_CTX ex_data for sharded session cache");
      }
    SSL_CTX_sess_set_get_cb (ctx->ssl_ctx, sharded_get_session_cb);
    SSL_CTX_sess_set_new_cb (ctx->ssl_ctx, sharded_new_session_cb);
    SSL_CTX_sess_set_remove_cb (ctx->ssl_ctx, sharded_remove_session_cb);

    SOCKET_LOG_INFO_MSG ("Created sharded session cache with %zu shards (%zu "
                         "sessions/shard, timeout %lds)",
                         actual_shards,
                         sessions_per_shard_final,
                         timeout_seconds);
  }
  EXCEPT (SocketTLS_Failed)
  {
    RERAISE;
  }
  END_TRY;
}


void
SocketTLSContext_get_sharded_stats (SocketTLSContext_T ctx,
                                    size_t *total_hits,
                                    size_t *total_misses,
                                    size_t *total_stores)
{
  if (!ctx || !ctx->sharded_enabled)
    {
      SocketTLSContext_get_cache_stats (
          ctx, total_hits, total_misses, total_stores);
      return;
    }

  size_t hits = 0, misses = 0, stores = 0;

  for (size_t i = 0; i < ctx->sharded_session_cache.num_shards; i++)
    {
      TLSSessionShard_T *shard = &ctx->sharded_session_cache.shards[i];
      pthread_mutex_lock (&shard->mutex);
      hits += shard->hits;
      misses += shard->misses;
      stores += shard->stores;
      pthread_mutex_unlock (&shard->mutex);
    }

  if (total_hits)
    *total_hits = hits;
  if (total_misses)
    *total_misses = misses;
  if (total_stores)
    *total_stores = stores;

  SOCKET_LOG_DEBUG_MSG ("Sharded cache stats: hits=%zu misses=%zu stores=%zu",
                        hits,
                        misses,
                        stores);
}


struct TLSPoolBuffer
{
  void *data;
  size_t size;
  int in_use;
  struct TLSPoolBuffer *next;
};


struct TLSBufferPool
{
  struct TLSPoolBuffer *buffers;
  struct TLSPoolBuffer *free_list;
  size_t buffer_size;
  size_t total_buffers;
  size_t in_use;
  pthread_mutex_t mutex;
  Arena_T arena;
  int owns_arena;
};

typedef struct TLSBufferPool *TLSBufferPool_T;


static void
pool_cleanup_owned (TLSBufferPool_T pool, Arena_T *arena)
{
  if (pool)
    free (pool);
  Arena_dispose (arena);
}


static TLSBufferPool_T
pool_alloc_struct (Arena_T pool_arena, int owns_arena)
{
  if (owns_arena)
    return malloc (sizeof (struct TLSBufferPool));

  return Arena_alloc (
      pool_arena, sizeof (struct TLSBufferPool), __FILE__, __LINE__);
}


static void
pool_init_fields (TLSBufferPool_T pool,
                  Arena_T pool_arena,
                  int owns_arena,
                  size_t buffer_size,
                  size_t num_buffers)
{
  pool->arena = pool_arena;
  pool->owns_arena = owns_arena;
  pool->buffer_size = buffer_size;
  pool->total_buffers = num_buffers;
  pool->in_use = 0;
  pool->free_list = NULL;
}


static int
pool_preallocate_buffers (TLSBufferPool_T pool,
                          Arena_T pool_arena,
                          size_t buffer_size,
                          size_t num_buffers)
{
  for (size_t i = 0; i < num_buffers; i++)
    {
      pool->buffers[i].data
          = Arena_alloc (pool_arena, buffer_size, __FILE__, __LINE__);
      if (!pool->buffers[i].data)
        return 0;

      pool->buffers[i].size = buffer_size;
      pool->buffers[i].in_use = 0;
      pool->buffers[i].next = pool->free_list;
      pool->free_list = &pool->buffers[i];
    }
  return 1;
}


TLSBufferPool_T
TLSBufferPool_new (size_t buffer_size, size_t num_buffers, Arena_T arena)
{
  Arena_T pool_arena = arena;
  int owns_arena = 0;

  if (!pool_arena)
    {
      pool_arena = Arena_new ();
      if (!pool_arena)
        return NULL;
      owns_arena = 1;
    }

  TLSBufferPool_T pool = pool_alloc_struct (pool_arena, owns_arena);
  if (!pool)
    {
      if (owns_arena)
        Arena_dispose (&pool_arena);
      return NULL;
    }

  pool_init_fields (pool, pool_arena, owns_arena, buffer_size, num_buffers);

  if (pthread_mutex_init (&pool->mutex, NULL) != 0)
    {
      if (owns_arena)
        pool_cleanup_owned (pool, &pool_arena);
      return NULL;
    }

  pool->buffers = Arena_alloc (pool_arena,
                               num_buffers * sizeof (struct TLSPoolBuffer),
                               __FILE__,
                               __LINE__);
  if (!pool->buffers)
    {
      pthread_mutex_destroy (&pool->mutex);
      if (owns_arena)
        pool_cleanup_owned (pool, &pool_arena);
      return NULL;
    }

  if (!pool_preallocate_buffers (pool, pool_arena, buffer_size, num_buffers))
    {
      pthread_mutex_destroy (&pool->mutex);
      if (owns_arena)
        pool_cleanup_owned (pool, &pool_arena);
      return NULL;
    }

  SOCKET_LOG_DEBUG_MSG ("Created TLS buffer pool: %zu buffers of %zu bytes",
                        num_buffers,
                        buffer_size);

  return pool;
}


void *
TLSBufferPool_acquire (TLSBufferPool_T pool)
{
  if (!pool)
    return NULL;

  pthread_mutex_lock (&pool->mutex);

  if (!pool->free_list)
    {
      pthread_mutex_unlock (&pool->mutex);
      return NULL;
    }

  struct TLSPoolBuffer *buf = pool->free_list;
  pool->free_list = buf->next;
  buf->in_use = 1;
  buf->next = NULL;
  pool->in_use++;

  pthread_mutex_unlock (&pool->mutex);

  return buf->data;
}


void
TLSBufferPool_release (TLSBufferPool_T pool, void *buffer)
{
  if (!pool || !buffer)
    return;

  pthread_mutex_lock (&pool->mutex);


  for (size_t i = 0; i < pool->total_buffers; i++)
    {
      if (pool->buffers[i].data == buffer)
        {
          pool->buffers[i].in_use = 0;
          pool->buffers[i].next = pool->free_list;
          pool->free_list = &pool->buffers[i];
          pool->in_use--;
          break;
        }
    }

  pthread_mutex_unlock (&pool->mutex);
}


void
TLSBufferPool_stats (TLSBufferPool_T pool,
                     size_t *total,
                     size_t *in_use,
                     size_t *available)
{
  if (!pool)
    {
      if (total)
        *total = 0;
      if (in_use)
        *in_use = 0;
      if (available)
        *available = 0;
      return;
    }

  pthread_mutex_lock (&pool->mutex);
  if (total)
    *total = pool->total_buffers;
  if (in_use)
    *in_use = pool->in_use;
  if (available)
    *available = pool->total_buffers - pool->in_use;
  pthread_mutex_unlock (&pool->mutex);
}


static TLSBufferPool_T
pool_destroy_mutex (TLSBufferPool_T *pool)
{
  TLSBufferPool_T p = *pool;
  pthread_mutex_destroy (&p->mutex);
  *pool = NULL;
  return p;
}


void
TLSBufferPool_free (TLSBufferPool_T *pool)
{
  if (!pool || !*pool)
    return;

  int owns_arena = (*pool)->owns_arena;
  Arena_T arena = (*pool)->arena;
  TLSBufferPool_T p = pool_destroy_mutex (pool);

  if (owns_arena)
    pool_cleanup_owned (p, &arena);
}


void
SocketTLSContext_set_early_data_replay_callback (
    SocketTLSContext_T ctx,
    SocketTLSEarlyDataReplayCallback callback,
    void *user_data)
{
  assert (ctx);

  if (!ctx->is_server)
    {
      RAISE_TLS_ERROR_MSG (SocketTLS_Failed,
                           "Replay callback only valid for server contexts");
    }

  ctx->early_data_replay_callback = (void *)callback;
  ctx->early_data_replay_user_data = user_data;

  if (callback)
    {
      SOCKET_LOG_DEBUG_MSG ("Registered 0-RTT replay protection callback");
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG ("Cleared 0-RTT replay protection callback");
    }
}


void
SocketTLSContext_require_early_data_replay (SocketTLSContext_T ctx, int require)
{
  assert (ctx);

  if (!ctx->is_server)
    {
      RAISE_TLS_ERROR_MSG (SocketTLS_Failed,
                           "Replay requirement only valid for server contexts");
    }

  ctx->early_data_replay_required = require ? 1 : 0;

  if (require)
    {
      SOCKET_LOG_DEBUG_MSG (
          "Enabled mandatory 0-RTT replay protection requirement");
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG (
          "Disabled mandatory 0-RTT replay protection requirement");
    }
}


int
SocketTLSContext_has_early_data_replay_callback (SocketTLSContext_T ctx)
{
  assert (ctx);
  return ctx->early_data_replay_callback != NULL;
}


int
SocketTLSContext_check_early_data_replay (SocketTLSContext_T ctx,
                                          const unsigned char *session_id,
                                          size_t session_id_len)
{
  assert (ctx);

  SocketTLSEarlyDataReplayCallback callback
      = (SocketTLSEarlyDataReplayCallback)ctx->early_data_replay_callback;

  if (!callback)
    {
      if (ctx->early_data_replay_required)
        {
          SOCKET_LOG_DEBUG_MSG (
              "Rejecting early data: replay protection required but no "
              "callback registered");
          SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_REPLAY_REJECTED);
          return 0;
        }


      SOCKET_LOG_DEBUG_MSG (
          "Accepting early data without replay protection (vulnerable)");
      return 1;
    }


  int result = callback (
      ctx, session_id, session_id_len, ctx->early_data_replay_user_data);

  if (result)
    {
      SOCKET_LOG_DEBUG_MSG ("Replay callback accepted early data");
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG ("Replay callback rejected early data (replay "
                            "detected or uncertain)");
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_EARLY_DATA_REPLAY_REJECTED);
    }

  return result;
}

#endif
