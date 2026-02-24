/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHAPPYEYEBALLS_PRIVATE_INCLUDED
#define SOCKETHAPPYEYEBALLS_PRIVATE_INCLUDED


#include "core/Arena.h"
#include "dns/SocketDNSResolver.h"
#include "poll/SocketPoll.h"
#include "socket/Socket.h"
#include "socket/SocketHappyEyeballs.h"

#include <netdb.h>
#include <stdint.h>
#include <time.h>


#ifndef SOCKET_HE_MAX_ATTEMPTS
#define SOCKET_HE_MAX_ATTEMPTS 8
#endif


#ifndef SOCKET_HE_ERROR_BUFSIZE
#define SOCKET_HE_ERROR_BUFSIZE 256
#endif


#ifndef SOCKET_HE_CONNECT_ERROR_BUFSIZE
#define SOCKET_HE_CONNECT_ERROR_BUFSIZE 512
#endif


typedef enum SocketHE_AttemptState
{
  HE_ATTEMPT_IDLE = 0,
  HE_ATTEMPT_CONNECTING,
  HE_ATTEMPT_CONNECTED,
  HE_ATTEMPT_FAILED
} SocketHE_AttemptState;


typedef struct SocketHE_AddressEntry
{
  Socket_T socket;
  struct addrinfo *addr;
  int family;

  int tried;

  SocketHE_AttemptState state;
  int error;
  int64_t start_time_ms;
  struct SocketHE_AddressEntry *next;
} SocketHE_AddressEntry_T;
typedef struct SocketHE_Attempt
{
  Socket_T socket;
  struct addrinfo *addr;
  SocketHE_AttemptState state;
  int error;
  int64_t start_time_ms;
  struct SocketHE_Attempt *next;
} SocketHE_Attempt_T;


struct SocketHE_T
{
  SocketHE_Config_T config;

  char *host;
  int port;


  SocketDNSResolver_T resolver;

  SocketPoll_T poll;


  Arena_T arena;
  Arena_T resolver_arena;
  int owns_resolver;

  int owns_poll;


  SocketDNSResolver_Query_T dns_query;
  struct addrinfo *resolved;

  volatile int dns_complete;
  int dns_error;
  volatile int dns_callback_pending;


  SocketHE_AddressEntry_T *addresses;

  SocketHE_AddressEntry_T *next_ipv6;
  SocketHE_AddressEntry_T *next_ipv4;
  int interleave_prefer_ipv6;


  SocketHE_Attempt_T *attempts;
  int attempt_count;

  Socket_T winner;


  int64_t start_time_ms;
  int64_t first_attempt_time_ms;
  int fallback_timer_armed;


  SocketHE_State state;
  char error_buf[SOCKET_HE_ERROR_BUFSIZE];
};


#define HE_FOREACH_ATTEMPT(he, iter) \
  for (SocketHE_Attempt_T *iter = (he)->attempts; iter; iter = iter->next)


#endif
