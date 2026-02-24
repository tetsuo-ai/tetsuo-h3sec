/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETWSH2_INCLUDED
#define SOCKETWSH2_INCLUDED

#include "http/SocketHTTP2.h"
#include "socket/SocketWS.h"

#ifdef __cplusplus
extern "C"
{
#endif


  extern int SocketWSH2_is_websocket_request (SocketHTTP2_Stream_T stream);


  extern SocketWS_T SocketWSH2_server_accept (SocketHTTP2_Stream_T stream,
                                              const SocketWS_Config *config);


  extern int SocketWSH2_is_supported (SocketHTTP2_Conn_T conn);


  extern SocketWS_T SocketWSH2_client_connect (SocketHTTP2_Conn_T conn,
                                               const char *path,
                                               const SocketWS_Config *config);


  extern SocketHTTP2_Stream_T SocketWSH2_get_stream (SocketWS_T ws);


  extern SocketHTTP2_Conn_T SocketWSH2_get_connection (SocketWS_T ws);

#ifdef __cplusplus
}
#endif

#endif
