/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_TLS_INCLUDED
#define SOCKETSIMPLE_TLS_INCLUDED


#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Socket *SocketSimple_Socket_T;


#define SOCKET_TLS_HANDSHAKE_TIMEOUT_MS 30000


  typedef struct
  {
    int timeout_ms;
    int verify_cert;
    const char *ca_file;
    const char *ca_path;
    const char *client_cert;
    const char *client_key;
    const char *alpn;
    int min_version;
  } SocketSimple_TLSOptions;


  extern void Socket_simple_tls_options_init (SocketSimple_TLSOptions *opts);


  extern SocketSimple_Socket_T
  Socket_simple_connect_tls (const char *host, int port);


  extern SocketSimple_Socket_T
  Socket_simple_connect_tls_ex (const char *host,
                                int port,
                                const SocketSimple_TLSOptions *opts);


  extern int
  Socket_simple_enable_tls (SocketSimple_Socket_T sock, const char *hostname);


  extern int Socket_simple_enable_tls_ex (SocketSimple_Socket_T sock,
                                          const char *hostname,
                                          const SocketSimple_TLSOptions *opts);


  extern SocketSimple_Socket_T Socket_simple_listen_tls (const char *host,
                                                         int port,
                                                         int backlog,
                                                         const char *cert_file,
                                                         const char *key_file);


  extern SocketSimple_Socket_T
  Socket_simple_accept_tls (SocketSimple_Socket_T server);


  extern int Socket_simple_is_tls (SocketSimple_Socket_T sock);


  extern const char *Socket_simple_get_alpn (SocketSimple_Socket_T sock);


  extern const char *Socket_simple_get_tls_version (SocketSimple_Socket_T sock);


  extern int Socket_simple_get_cert_info (SocketSimple_Socket_T sock,
                                          char *buf,
                                          size_t len);


  extern int
  Socket_simple_get_cert_cn (SocketSimple_Socket_T sock, char *buf, size_t len);


  extern const char *Socket_simple_get_cipher (SocketSimple_Socket_T sock);


  extern int Socket_simple_is_session_reused (SocketSimple_Socket_T sock);


  extern int Socket_simple_session_save (SocketSimple_Socket_T sock,
                                         unsigned char *buf,
                                         size_t *len);


  extern int Socket_simple_session_restore (SocketSimple_Socket_T sock,
                                            const unsigned char *buf,
                                            size_t len);

#ifdef __cplusplus
}
#endif

#endif
