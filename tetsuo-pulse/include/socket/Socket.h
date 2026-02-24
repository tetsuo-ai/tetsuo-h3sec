/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKET_INCLUDED
#define SOCKET_INCLUDED


#include "core/Except.h"
#include "core/SocketConfig.h"
#include "dns/SocketDNS.h"
#include "socket/SocketCommon.h"

#define T Socket_T


typedef struct T *T;


extern const Except_T Socket_Failed;


extern const Except_T Socket_Closed;


extern const Except_T SocketUnix_Failed;


extern int Socket_error_is_retryable (int err);


extern T Socket_new (int domain, int type, int protocol);


extern void SocketPair_new (int type, T *socket1, T *socket2);


extern void Socket_free (T *socket);


extern T Socket_new_from_fd (int fd);


extern int Socket_debug_live_count (void);


typedef struct SocketStats
{
  uint64_t bytes_sent;
  uint64_t bytes_received;


  uint64_t packets_sent;
  uint64_t packets_received;


  uint64_t send_errors;
  uint64_t recv_errors;


  int64_t create_time_ms;
  int64_t connect_time_ms;
  int64_t last_send_time_ms;

  int64_t last_recv_time_ms;


  int32_t rtt_us;
  int32_t rtt_var_us;
} SocketStats_T;


extern void Socket_getstats (const T socket, SocketStats_T *stats);


extern void Socket_resetstats (T socket);


extern int Socket_probe (const T socket, int timeout_ms);


extern int Socket_get_error (const T socket);


extern int Socket_is_readable (const T socket);


extern int Socket_is_writable (const T socket);

#ifdef __linux__


typedef struct SocketTCPInfo
{
  uint8_t state;
  uint8_t ca_state;
  uint8_t retransmits;
  uint8_t probes;
  uint8_t backoff;


  uint8_t options;
  uint8_t snd_wscale;
  uint8_t rcv_wscale;


  uint32_t rto_us;
  uint32_t ato_us;
  uint32_t snd_mss;
  uint32_t rcv_mss;


  uint32_t unacked;
  uint32_t sacked;
  uint32_t lost;
  uint32_t retrans;
  uint32_t fackets;


  uint32_t last_data_sent_ms;
  uint32_t last_ack_sent_ms;
  uint32_t last_data_recv_ms;
  uint32_t last_ack_recv_ms;


  uint32_t pmtu;
  uint32_t rcv_ssthresh;
  uint32_t rtt_us;
  uint32_t rttvar_us;
  uint32_t snd_ssthresh;
  uint32_t snd_cwnd;
  uint32_t advmss;
  uint32_t reordering;


  uint32_t rcv_rtt_us;
  uint32_t rcv_space;

  uint32_t total_retrans;


  uint64_t pacing_rate;
  uint64_t max_pacing_rate;


  uint64_t bytes_acked;
  uint64_t bytes_received;


  uint32_t segs_out;
  uint32_t segs_in;


  uint32_t notsent_bytes;
  uint32_t min_rtt_us;
  uint32_t data_segs_in;
  uint32_t data_segs_out;

  uint64_t delivery_rate;
} SocketTCPInfo;


extern int Socket_get_tcp_info (const T socket, SocketTCPInfo *info);
#endif


extern int32_t Socket_get_rtt (const T socket);


extern int32_t Socket_get_cwnd (const T socket);


extern void Socket_bind (T socket, const char *host, int port);


extern void Socket_listen (T socket, int backlog);


extern T Socket_accept (T socket);


extern void Socket_connect (T socket, const char *host, int port);


extern ssize_t Socket_send (T socket, const void *buf, size_t len);


extern ssize_t Socket_recv (T socket, void *buf, size_t len);


extern ssize_t Socket_sendall (T socket, const void *buf, size_t len);


extern ssize_t Socket_recvall (T socket, void *buf, size_t len);


extern ssize_t Socket_sendv (T socket, const struct iovec *iov, int iovcnt);


extern ssize_t Socket_recvv (T socket, struct iovec *iov, int iovcnt);


extern ssize_t Socket_sendvall (T socket, const struct iovec *iov, int iovcnt);


extern ssize_t Socket_recvvall (T socket, struct iovec *iov, int iovcnt);


extern ssize_t
Socket_sendfile (T socket, int file_fd, off_t *offset, size_t count);


extern ssize_t
Socket_sendfileall (T socket, int file_fd, off_t *offset, size_t count);


extern ssize_t
Socket_sendall_timeout (T socket, const void *buf, size_t len, int timeout_ms);


extern ssize_t
Socket_recvall_timeout (T socket, void *buf, size_t len, int timeout_ms);


extern ssize_t Socket_sendv_timeout (T socket,
                                     const struct iovec *iov,
                                     int iovcnt,
                                     int timeout_ms);


extern ssize_t
Socket_recvv_timeout (T socket, struct iovec *iov, int iovcnt, int timeout_ms);


extern ssize_t Socket_splice (T socket_in, T socket_out, size_t len);


extern int Socket_cork (T socket, int enable);


extern ssize_t Socket_peek (T socket, void *buf, size_t len);


extern T Socket_dup (T socket);


extern T Socket_dup2 (T socket, int target_fd);


extern ssize_t Socket_sendmsg (T socket, const struct msghdr *msg, int flags);


extern ssize_t Socket_recvmsg (T socket, struct msghdr *msg, int flags);


extern int Socket_isconnected (T socket);


extern int Socket_isbound (T socket);


extern int Socket_islistening (T socket);


extern int Socket_fd (const T socket);


extern const char *Socket_getpeeraddr (const T socket);


extern int Socket_getpeerport (const T socket);


extern const char *Socket_getlocaladdr (const T socket);


extern int Socket_getlocalport (const T socket);


extern void Socket_setnonblocking (T socket);


extern void Socket_setreuseaddr (T socket);


extern void Socket_setreuseport (T socket);


extern void Socket_settimeout (T socket, int timeout_sec);


extern void Socket_setkeepalive (T socket, int idle, int interval, int count);


extern void Socket_setnodelay (T socket, int nodelay);


extern int Socket_gettimeout (T socket);


extern void
Socket_getkeepalive (T socket, int *idle, int *interval, int *count);


extern int Socket_getnodelay (T socket);


extern int Socket_getrcvbuf (T socket);


extern int Socket_getsndbuf (T socket);


extern void Socket_setrcvbuf (T socket, int size);


extern void Socket_setsndbuf (T socket, int size);


extern void Socket_setcongestion (T socket, const char *algorithm);


extern int Socket_getcongestion (T socket, char *algorithm, size_t len);


extern void Socket_setfastopen (T socket, int enable);


extern int Socket_getfastopen (T socket);


extern void Socket_setusertimeout (T socket, unsigned int timeout_ms);


extern unsigned int Socket_getusertimeout (T socket);


extern void Socket_shutdown (T socket, int how);


extern void Socket_setcloexec (T socket, int enable);


extern void Socket_setdeferaccept (T socket, int timeout_sec);


extern int Socket_getdeferaccept (T socket);


extern void Socket_timeouts_get (const T socket, SocketTimeouts_T *timeouts);


extern void Socket_timeouts_set (T socket, const SocketTimeouts_T *timeouts);


extern void Socket_timeouts_getdefaults (SocketTimeouts_T *timeouts);


extern void Socket_timeouts_setdefaults (const SocketTimeouts_T *timeouts);


extern void
Socket_timeouts_set_extended (T socket,
                              const SocketTimeouts_Extended_T *extended);


extern void Socket_timeouts_get_extended (const T socket,
                                          SocketTimeouts_Extended_T *extended);


extern void Socket_setbandwidth (T socket, size_t bytes_per_sec);


extern size_t Socket_getbandwidth (T socket);


extern ssize_t Socket_send_limited (T socket, const void *buf, size_t len);


extern ssize_t Socket_recv_limited (T socket, void *buf, size_t len);


extern int64_t Socket_bandwidth_wait_ms (T socket, size_t bytes);


extern void Socket_bind_unix (T socket, const char *path);


extern void Socket_connect_unix (T socket, const char *path);


extern int Socket_getpeerpid (const T socket);


extern int Socket_getpeeruid (const T socket);


extern int Socket_getpeergid (const T socket);


extern int Socket_sendfd (T socket, int fd_to_pass);


extern int Socket_recvfd (T socket, int *fd_received);


extern int Socket_sendfds (T socket, const int *fds, size_t count);


extern int
Socket_recvfds (T socket, int *fds, size_t max_count, size_t *received_count);


extern void
SocketUnix_bind (SocketBase_T base, const char *path, Except_T exc_type);


extern void
SocketUnix_connect (SocketBase_T base, const char *path, Except_T exc_type);


extern int SocketUnix_validate_unix_path (const char *path, size_t path_len);


extern Request_T
Socket_bind_async (SocketDNS_T dns, T socket, const char *host, int port);


extern void Socket_bind_async_cancel (SocketDNS_T dns, Request_T req);


extern Request_T
Socket_connect_async (SocketDNS_T dns, T socket, const char *host, int port);


extern void Socket_connect_async_cancel (SocketDNS_T dns, Request_T req);


extern void Socket_bind_with_addrinfo (T socket, struct addrinfo *res);


extern void Socket_connect_with_addrinfo (T socket, struct addrinfo *res);


extern int Socket_ignore_sigpipe (void);


extern T Socket_listen_tcp (const char *host, int port, int backlog);


extern T Socket_connect_tcp (const char *host, int port, int timeout_ms);


extern T Socket_accept_timeout (T socket, int timeout_ms);


extern int
Socket_connect_nonblocking (T socket, const char *ip_address, int port);


extern T Socket_listen_unix (const char *path, int backlog);


extern void
Socket_connect_unix_timeout (T socket, const char *path, int timeout_ms);


extern int Socket_sendfd (T socket, int fd_to_pass);


extern int Socket_recvfd (T socket, int *fd_received);


extern int Socket_sendfds (T socket, const int *fds, size_t count);


extern int
Socket_recvfds (T socket, int *fds, size_t max_count, size_t *received_count);

#undef T


#endif
