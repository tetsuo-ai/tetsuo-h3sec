/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETWS_TRANSPORT_INCLUDED
#define SOCKETWS_TRANSPORT_INCLUDED

#include <stddef.h>
#include <sys/types.h>

#include "core/Arena.h"
#include "socket/Socket.h"


struct SocketHTTP2_Stream;
typedef struct SocketHTTP2_Stream *SocketHTTP2_Stream_T;

struct SocketHTTP2_Conn;
typedef struct SocketHTTP2_Conn *SocketHTTP2_Conn_T;


typedef struct SocketWS_Transport *SocketWS_Transport_T;


typedef enum
{
  SOCKETWS_TRANSPORT_SOCKET,
  SOCKETWS_TRANSPORT_H2STREAM
} SocketWS_TransportType;


typedef ssize_t (*SocketWS_TransportSend) (void *ctx,
                                           const void *data,
                                           size_t len);


typedef ssize_t (*SocketWS_TransportRecv) (void *ctx, void *buf, size_t len);


typedef int (*SocketWS_TransportClose) (void *ctx, int orderly);


typedef int (*SocketWS_TransportGetFd) (void *ctx);


typedef void (*SocketWS_TransportFree) (void *ctx);


typedef struct
{
  SocketWS_TransportSend send;
  SocketWS_TransportRecv recv;
  SocketWS_TransportClose close;
  SocketWS_TransportGetFd get_fd;
  SocketWS_TransportFree free;
} SocketWS_TransportOps;


struct SocketWS_Transport
{
  SocketWS_TransportType type;
  const SocketWS_TransportOps *ops;
  void *ctx;
  Arena_T arena;
  int requires_masking;
};


extern SocketWS_Transport_T
SocketWS_Transport_socket (Arena_T arena, Socket_T socket, int is_client);


extern SocketWS_Transport_T
SocketWS_Transport_h2stream (Arena_T arena, SocketHTTP2_Stream_T stream);


extern SocketWS_TransportType
SocketWS_Transport_type (SocketWS_Transport_T transport);


extern int SocketWS_Transport_requires_masking (SocketWS_Transport_T transport);


extern ssize_t SocketWS_Transport_send (SocketWS_Transport_T transport,
                                        const void *data,
                                        size_t len);


extern ssize_t
SocketWS_Transport_recv (SocketWS_Transport_T transport, void *buf, size_t len);


extern int
SocketWS_Transport_close (SocketWS_Transport_T transport, int orderly);


extern int SocketWS_Transport_get_fd (SocketWS_Transport_T transport);


extern void SocketWS_Transport_free (SocketWS_Transport_T *transport);


extern Socket_T SocketWS_Transport_get_socket (SocketWS_Transport_T transport);


extern SocketHTTP2_Stream_T
SocketWS_Transport_get_h2stream (SocketWS_Transport_T transport);

#endif
