/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_TCP_INCLUDED
#define SOCKETSIMPLE_TCP_INCLUDED


#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Socket *SocketSimple_Socket_T;


  extern SocketSimple_Socket_T
  Socket_simple_connect (const char *host, int port);


  extern SocketSimple_Socket_T
  Socket_simple_connect_timeout (const char *host, int port, int timeout_ms);


  extern SocketSimple_Socket_T
  Socket_simple_listen (const char *host, int port, int backlog);


  extern SocketSimple_Socket_T
  Socket_simple_accept (SocketSimple_Socket_T server);


  extern SocketSimple_Socket_T
  Socket_simple_accept_timeout (SocketSimple_Socket_T server, int timeout_ms);


  extern int
  Socket_simple_send (SocketSimple_Socket_T sock, const void *data, size_t len);


  extern ssize_t
  Socket_simple_recv (SocketSimple_Socket_T sock, void *buf, size_t len);


  extern ssize_t Socket_simple_recv_timeout (SocketSimple_Socket_T sock,
                                             void *buf,
                                             size_t len,
                                             int timeout_ms);


  extern int
  Socket_simple_recv_all (SocketSimple_Socket_T sock, void *buf, size_t len);


  extern ssize_t Socket_simple_recv_line (SocketSimple_Socket_T sock,
                                          char *buf,
                                          size_t maxlen);


  extern int Socket_simple_set_timeout (SocketSimple_Socket_T sock,
                                        int send_ms,
                                        int recv_ms);


  extern int Socket_simple_fd (SocketSimple_Socket_T sock);


  extern int Socket_simple_is_connected (SocketSimple_Socket_T sock);


  extern void Socket_simple_close (SocketSimple_Socket_T *sock);


  extern SocketSimple_Socket_T
  Socket_simple_udp_bind (const char *host, int port);


  extern SocketSimple_Socket_T Socket_simple_udp_new (void);


  extern int Socket_simple_udp_sendto (SocketSimple_Socket_T sock,
                                       const void *data,
                                       size_t len,
                                       const char *host,
                                       int port);


  extern ssize_t Socket_simple_udp_recvfrom (SocketSimple_Socket_T sock,
                                             void *buf,
                                             size_t len,
                                             char *from_host,
                                             size_t host_len,
                                             int *from_port);


  extern int Socket_simple_udp_join_multicast (SocketSimple_Socket_T sock,
                                               const char *group,
                                               const char *iface);


  extern int Socket_simple_udp_leave_multicast (SocketSimple_Socket_T sock,
                                                const char *group,
                                                const char *iface);


  extern int
  Socket_simple_udp_set_multicast_ttl (SocketSimple_Socket_T sock, int ttl);


  extern int
  Socket_simple_udp_set_multicast_loopback (SocketSimple_Socket_T sock,
                                            int enable);


  extern int
  Socket_simple_udp_set_multicast_interface (SocketSimple_Socket_T sock,
                                             const char *iface);


  extern int
  Socket_simple_udp_set_broadcast (SocketSimple_Socket_T sock, int enable);


  extern int Socket_simple_udp_set_ttl (SocketSimple_Socket_T sock, int ttl);


  extern int Socket_simple_udp_connect (SocketSimple_Socket_T sock,
                                        const char *host,
                                        int port);


  extern ssize_t Socket_simple_udp_send (SocketSimple_Socket_T sock,
                                         const void *data,
                                         size_t len);


  extern ssize_t
  Socket_simple_udp_recv (SocketSimple_Socket_T sock, void *buf, size_t len);


  extern SocketSimple_Socket_T Socket_simple_connect_unix (const char *path);


  extern SocketSimple_Socket_T
  Socket_simple_listen_unix (const char *path, int backlog);


  extern int Socket_simple_set_nodelay (SocketSimple_Socket_T sock, int enable);


  extern int Socket_simple_get_nodelay (SocketSimple_Socket_T sock);


  extern int Socket_simple_set_keepalive (SocketSimple_Socket_T sock,
                                          int enable,
                                          int idle_secs,
                                          int interval_secs,
                                          int count);


  extern int Socket_simple_get_keepalive (SocketSimple_Socket_T sock,
                                          int *enabled,
                                          int *idle_secs,
                                          int *interval_secs,
                                          int *count);


  extern int Socket_simple_set_sndbuf (SocketSimple_Socket_T sock, int size);


  extern int Socket_simple_get_sndbuf (SocketSimple_Socket_T sock);


  extern int Socket_simple_set_rcvbuf (SocketSimple_Socket_T sock, int size);


  extern int Socket_simple_get_rcvbuf (SocketSimple_Socket_T sock);


  extern int
  Socket_simple_set_blocking (SocketSimple_Socket_T sock, int blocking);


  extern int Socket_simple_is_blocking (SocketSimple_Socket_T sock);


  extern int
  Socket_simple_set_reuseaddr (SocketSimple_Socket_T sock, int enable);


  extern int
  Socket_simple_set_reuseport (SocketSimple_Socket_T sock, int enable);


  extern int Socket_simple_get_local_addr (SocketSimple_Socket_T sock,
                                           char *host,
                                           size_t host_len,
                                           int *port);


  extern int Socket_simple_get_peer_addr (SocketSimple_Socket_T sock,
                                          char *host,
                                          size_t host_len,
                                          int *port);


  extern int Socket_simple_get_peer_creds (SocketSimple_Socket_T sock,
                                           int *pid,
                                           int *uid,
                                           int *gid);

#include <sys/uio.h>


  extern ssize_t Socket_simple_sendv (SocketSimple_Socket_T sock,
                                      const struct iovec *iov,
                                      int iovcnt);


  extern ssize_t Socket_simple_recvv (SocketSimple_Socket_T sock,
                                      struct iovec *iov,
                                      int iovcnt);

#ifdef __cplusplus
}
#endif

#endif
