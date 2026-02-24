/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_HTTP_INCLUDED
#define SOCKETSIMPLE_HTTP_INCLUDED


#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct
  {
    int status_code;
    char *body;
    size_t body_len;
    char *content_type;

    char *location;

  } SocketSimple_HTTPResponse;


  typedef struct SocketSimple_HTTP *SocketSimple_HTTP_T;


  typedef struct
  {
    int connect_timeout_ms;
    int request_timeout_ms;
    int max_redirects;
    int verify_ssl;
    const char *user_agent;
    const char *proxy_url;
    const char *auth_user;
    const char *auth_pass;
    const char *bearer_token;
  } SocketSimple_HTTPOptions;


  extern void Socket_simple_http_options_init (SocketSimple_HTTPOptions *opts);


  extern int
  Socket_simple_http_get (const char *url, SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_get_ex (const char *url,
                                        const char **headers,
                                        SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_post (const char *url,
                                      const char *content_type,
                                      const void *body,
                                      size_t body_len,
                                      SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_put (const char *url,
                                     const char *content_type,
                                     const void *body,
                                     size_t body_len,
                                     SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_delete (const char *url,
                                        SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_head (const char *url,
                                      SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_patch (const char *url,
                                       const char *content_type,
                                       const void *body,
                                       size_t body_len,
                                       SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_options (const char *url,
                                         SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_post_ex (const char *url,
                                         const char **headers,
                                         const char *content_type,
                                         const void *body,
                                         size_t body_len,
                                         SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_put_ex (const char *url,
                                        const char **headers,
                                        const char *content_type,
                                        const void *body,
                                        size_t body_len,
                                        SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_delete_ex (const char *url,
                                           const char **headers,
                                           SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_head_ex (const char *url,
                                         const char **headers,
                                         SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_patch_ex (const char *url,
                                          const char **headers,
                                          const char *content_type,
                                          const void *body,
                                          size_t body_len,
                                          SocketSimple_HTTPResponse *response);


  extern int
  Socket_simple_http_options_ex (const char *url,
                                 const char **headers,
                                 SocketSimple_HTTPResponse *response);


  typedef enum
  {
    SIMPLE_HTTP_GET,
    SIMPLE_HTTP_POST,
    SIMPLE_HTTP_PUT,
    SIMPLE_HTTP_DELETE,
    SIMPLE_HTTP_HEAD,
    SIMPLE_HTTP_PATCH,
    SIMPLE_HTTP_OPTIONS
  } SocketSimple_HTTPMethod;


  extern int Socket_simple_http_request (SocketSimple_HTTPMethod method,
                                         const char *url,
                                         const char **headers,
                                         const void *body,
                                         size_t body_len,
                                         const SocketSimple_HTTPOptions *opts,
                                         SocketSimple_HTTPResponse *response);


  extern int Socket_simple_http_get_json (const char *url,
                                          char **json_out,
                                          size_t *json_len);


  extern int Socket_simple_http_post_json (const char *url,
                                           const char *json_body,
                                           char **json_out,
                                           size_t *json_len);


  extern int Socket_simple_http_put_json (const char *url,
                                          const char *json_body,
                                          char **json_out,
                                          size_t *json_len);


  extern int
  Socket_simple_http_download (const char *url, const char *filepath);


  extern int Socket_simple_http_upload (const char *url,
                                        const char *filepath,
                                        const char *content_type);


  extern SocketSimple_HTTP_T Socket_simple_http_new (void);


  extern SocketSimple_HTTP_T
  Socket_simple_http_new_ex (const SocketSimple_HTTPOptions *opts);


  extern int
  Socket_simple_http_client_get (SocketSimple_HTTP_T client,
                                 const char *url,
                                 SocketSimple_HTTPResponse *response);


  extern int
  Socket_simple_http_client_post (SocketSimple_HTTP_T client,
                                  const char *url,
                                  const char *content_type,
                                  const void *body,
                                  size_t body_len,
                                  SocketSimple_HTTPResponse *response);


  extern void Socket_simple_http_free (SocketSimple_HTTP_T *client);


  extern void
  Socket_simple_http_response_free (SocketSimple_HTTPResponse *response);

#ifdef __cplusplus
}
#endif

#endif
