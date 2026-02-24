/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNS_PRIVATE_INCLUDED
#define SOCKETDNS_PRIVATE_INCLUDED


#include <netdb.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>


#include "core/Except.h"
#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "socket/SocketCommon.h"


#ifdef EAI_CANCELLED
#define DNS_CANCELLATION_ERROR EAI_CANCELLED
#else
#define DNS_CANCELLATION_ERROR EAI_AGAIN
#endif


typedef struct SocketDNS_Request_T SocketDNS_Request_T;


typedef struct Arena_T *Arena_T;


typedef void (*SocketDNS_Callback) (SocketDNS_Request_T *,
                                    struct addrinfo *,
                                    int,
                                    void *);


typedef enum
{
  REQ_PENDING,
  REQ_PROCESSING,

  REQ_COMPLETE,

  REQ_CANCELLED
} RequestState;


enum DnsCleanupLevel
{
  DNS_CLEAN_NONE = 0,
  DNS_CLEAN_MUTEX,
  DNS_CLEAN_PIPE,
  DNS_CLEAN_ARENA
};


struct SocketDNS_Request_T
{
  char *host;
  int port;
  SocketDNS_Callback callback;
  void *callback_data;
  RequestState state;
  struct addrinfo *result;
  int error;
  struct SocketDNS_Request_T *queue_next;
  struct SocketDNS_Request_T *hash_next;
  unsigned hash_value;
  int64_t submit_time_ms;


  int timeout_override_ms;
  struct SocketDNS_T *dns_resolver;
};


struct SocketDNS_CacheEntry
{
  char *hostname;
  struct addrinfo *result;
  int64_t insert_time_ms;
  int64_t last_access_ms;
  struct SocketDNS_CacheEntry *hash_next;
  struct SocketDNS_CacheEntry *lru_prev;
  struct SocketDNS_CacheEntry *lru_next;
};


typedef struct SocketDNSResolver_T *SocketDNSResolver_T;


struct SocketDNS_T
{
  Arena_T arena;
  size_t max_pending;
  size_t pending_count;
  struct SocketDNS_Request_T *request_hash[SOCKET_DNS_REQUEST_HASH_SIZE];

  pthread_mutex_t mutex;
  int shutdown;
  int pipefd[2];
  int request_timeout_ms;


  struct SocketDNS_CacheEntry *cache_hash[SOCKET_DNS_CACHE_HASH_SIZE];

  struct SocketDNS_CacheEntry *cache_lru_head;

  struct SocketDNS_CacheEntry *cache_lru_tail;
  size_t cache_size;
  size_t cache_max_entries;
  int cache_ttl_seconds;
  uint64_t cache_hits;
  uint64_t cache_misses;
  uint64_t cache_evictions;
  uint64_t cache_insertions;


  int prefer_ipv6;
  char **custom_nameservers;
  size_t nameserver_count;
  char **search_domains;
  size_t search_domain_count;


  SocketDNSResolver_T resolver;
  Arena_T resolver_arena;
};


#define COMPLETION_SIGNAL_BYTE SOCKET_DNS_COMPLETION_SIGNAL_BYTE


#define SIGNAL_DNS_COMPLETION(dns) \
  do                               \
    {                              \
      signal_completion (dns);     \
    }                              \
  while (0)


#define SANITIZE_TIMEOUT_MS(timeout_ms) ((timeout_ms) < 0 ? 0 : (timeout_ms))


#define DNS_LOCKED_INT_GETTER(dns, field)                           \
  ({                                                                \
    int _value;                                                     \
    int _lock_err = pthread_mutex_lock (&(dns)->mutex);             \
    if (_lock_err != 0)                                             \
      {                                                             \
        SOCKET_RAISE_FMT (SocketDNS,                                \
                          SocketDNS_Failed,                         \
                          "Mutex lock failed for " #field ": %s",   \
                          strerror (_lock_err));                    \
      }                                                             \
    _value = (dns)->field;                                          \
    int _unlock_err = pthread_mutex_unlock (&(dns)->mutex);         \
    if (_unlock_err != 0)                                           \
      {                                                             \
        SOCKET_RAISE_FMT (SocketDNS,                                \
                          SocketDNS_Failed,                         \
                          "Mutex unlock failed for " #field ": %s", \
                          strerror (_unlock_err));                  \
      }                                                             \
    _value;                                                         \
  })


#define DNS_LOCKED_SIZE_GETTER(dns, field)                          \
  ({                                                                \
    size_t _value;                                                  \
    int _lock_err = pthread_mutex_lock (&(dns)->mutex);             \
    if (_lock_err != 0)                                             \
      {                                                             \
        SOCKET_RAISE_FMT (SocketDNS,                                \
                          SocketDNS_Failed,                         \
                          "Mutex lock failed for " #field ": %s",   \
                          strerror (_lock_err));                    \
      }                                                             \
    _value = (dns)->field;                                          \
    int _unlock_err = pthread_mutex_unlock (&(dns)->mutex);         \
    if (_unlock_err != 0)                                           \
      {                                                             \
        SOCKET_RAISE_FMT (SocketDNS,                                \
                          SocketDNS_Failed,                         \
                          "Mutex unlock failed for " #field ": %s", \
                          strerror (_unlock_err));                  \
      }                                                             \
    _value;                                                         \
  })


#define DNS_LOCKED_INT_SETTER(dns, field, value)                      \
  do                                                                  \
    {                                                                 \
      int _lock_err = pthread_mutex_lock (&(dns)->mutex);             \
      if (_lock_err != 0)                                             \
        {                                                             \
          SOCKET_RAISE_FMT (SocketDNS,                                \
                            SocketDNS_Failed,                         \
                            "Mutex lock failed for " #field ": %s",   \
                            strerror (_lock_err));                    \
        }                                                             \
      (dns)->field = (value);                                         \
      int _unlock_err = pthread_mutex_unlock (&(dns)->mutex);         \
      if (_unlock_err != 0)                                           \
        {                                                             \
          SOCKET_RAISE_FMT (SocketDNS,                                \
                            SocketDNS_Failed,                         \
                            "Mutex unlock failed for " #field ": %s", \
                            strerror (_unlock_err));                  \
        }                                                             \
    }                                                                 \
  while (0)

extern const Except_T SocketDNS_Failed;


extern void
free_request_list (struct SocketDNS_Request_T *head, int use_hash_next);
extern void free_hash_table_requests (struct SocketDNS_T *dns);
extern void free_all_requests (struct SocketDNS_T *dns);


extern struct SocketDNS_Request_T *
allocate_request_structure (struct SocketDNS_T *dns);
extern void allocate_request_hostname (struct SocketDNS_T *dns,
                                       struct SocketDNS_Request_T *req,
                                       const char *host,
                                       size_t host_len);
extern void initialize_request_fields (struct SocketDNS_Request_T *req,
                                       int port,
                                       SocketDNS_Callback callback,
                                       void *data);
extern struct SocketDNS_Request_T *allocate_request (struct SocketDNS_T *dns,
                                                     const char *host,
                                                     size_t host_len,
                                                     int port,
                                                     SocketDNS_Callback cb,
                                                     void *data);
extern int check_queue_limit (const struct SocketDNS_T *dns);


extern int request_effective_timeout_ms (const struct SocketDNS_T *dns,
                                         const struct SocketDNS_Request_T *req);
extern int request_timed_out (const struct SocketDNS_T *dns,
                              const struct SocketDNS_Request_T *req);
extern void
mark_request_timeout (struct SocketDNS_T *dns, struct SocketDNS_Request_T *req);
extern void handle_request_timeout (struct SocketDNS_T *dns,
                                    struct SocketDNS_Request_T *req);


extern void initialize_addrinfo_hints (struct addrinfo *hints);
extern void store_resolution_result (struct SocketDNS_T *dns,
                                     struct SocketDNS_Request_T *req,
                                     struct addrinfo *result,
                                     int error);
extern int perform_dns_resolution (const struct SocketDNS_Request_T *req,
                                   const struct addrinfo *hints,
                                   struct addrinfo **result);
extern void
invoke_callback (struct SocketDNS_T *dns, struct SocketDNS_Request_T *req);


extern void validate_resolve_params (const char *host, int port);


extern void
hash_table_insert (struct SocketDNS_T *dns, struct SocketDNS_Request_T *req);
extern void
hash_table_remove (struct SocketDNS_T *dns, struct SocketDNS_Request_T *req);


extern void signal_completion (struct SocketDNS_T *dns);
extern int dns_cancellation_error (void);
extern void cancel_pending_request (struct SocketDNS_T *dns,
                                    struct SocketDNS_Request_T *req);


extern struct SocketDNS_CacheEntry *
cache_lookup (struct SocketDNS_T *dns, const char *hostname);
extern void cache_insert (struct SocketDNS_T *dns,
                          const char *hostname,
                          struct addrinfo *result);
extern void cache_clear_locked (struct SocketDNS_T *dns);

#endif
