/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_DTLS_INCLUDED
#define SOCKETSIMPLE_DTLS_INCLUDED


#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C"
{
#endif


#define SOCKET_SIMPLE_DTLS_DEFAULT_MTU 1400


  typedef struct SocketSimple_DTLSOptions
  {
    int timeout_ms;
    int verify_cert;
    const char *ca_file;
    const char *ca_path;
    const char *client_cert;
    const char *client_key;
    size_t mtu;
    const char **alpn;
    size_t alpn_count;
  } SocketSimple_DTLSOptions;


  extern SocketSimple_Socket_T
  Socket_simple_dtls_connect (const char *host, int port);


  extern SocketSimple_Socket_T
  Socket_simple_dtls_connect_ex (const char *host,
                                 int port,
                                 const SocketSimple_DTLSOptions *opts);


  extern int Socket_simple_dtls_enable (SocketSimple_Socket_T sock,
                                        const char *hostname,
                                        const SocketSimple_DTLSOptions *opts);


  extern SocketSimple_Socket_T Socket_simple_dtls_listen (const char *host,
                                                          int port,
                                                          const char *cert_file,
                                                          const char *key_file);


  extern SocketSimple_Socket_T
  Socket_simple_dtls_accept (SocketSimple_Socket_T server_sock, int timeout_ms);


  extern ssize_t Socket_simple_dtls_send (SocketSimple_Socket_T sock,
                                          const void *data,
                                          size_t len);


  extern ssize_t
  Socket_simple_dtls_recv (SocketSimple_Socket_T sock, void *buf, size_t len);


  extern ssize_t Socket_simple_dtls_sendto (SocketSimple_Socket_T sock,
                                            const void *data,
                                            size_t len,
                                            const char *host,
                                            int port);


  extern ssize_t Socket_simple_dtls_recvfrom (SocketSimple_Socket_T sock,
                                              void *buf,
                                              size_t len,
                                              char *host,
                                              size_t host_len,
                                              int *port);


  extern int
  Socket_simple_dtls_handshake (SocketSimple_Socket_T sock, int timeout_ms);


  extern int Socket_simple_dtls_shutdown (SocketSimple_Socket_T sock);


  extern int
  Socket_simple_dtls_set_mtu (SocketSimple_Socket_T sock, size_t mtu);


  extern int Socket_simple_is_dtls (SocketSimple_Socket_T sock);


  extern int Socket_simple_dtls_is_handshake_done (SocketSimple_Socket_T sock);


  extern const char *Socket_simple_dtls_cipher (SocketSimple_Socket_T sock);


  extern const char *Socket_simple_dtls_version (SocketSimple_Socket_T sock);


  extern size_t Socket_simple_dtls_mtu (SocketSimple_Socket_T sock);


  extern const char *Socket_simple_dtls_alpn (SocketSimple_Socket_T sock);


  extern int Socket_simple_dtls_is_session_reused (SocketSimple_Socket_T sock);


  extern void
  Socket_simple_dtls_options_defaults (SocketSimple_DTLSOptions *opts);

#ifdef __cplusplus
}
#endif

#endif
