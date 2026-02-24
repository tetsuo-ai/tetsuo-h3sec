/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <time.h>

#include "core/SocketError.h"
#include "core/SocketLog.h"
#include "core/SocketMetrics.h"
#include "core/SocketUtil.h"
#include "http/SocketHTTP.h"
#include "http/SocketHTTP1.h"
#include "http/SocketHTTPServer-private.h"
#include "http/SocketHTTPServer.h"
#include "socket/Socket.h"

#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "HTTPServer-Static"


SOCKET_DECLARE_MODULE_EXCEPTION (SocketHTTPServer);


#ifndef HTTPSERVER_STATIC_MAX_PATH
#define HTTPSERVER_STATIC_MAX_PATH SOCKET_MAX_PATH_LEN
#endif


#define RANGE_HEADER_PREFIX "bytes="


#ifndef HTTP_DATE_BUFFER_SIZE
#define HTTP_DATE_BUFFER_SIZE 30
#endif


static const struct
{
  const char *extension;
  const char *mime_type;
} mime_types[] = {

  { ".html", "text/html; charset=utf-8" },
  { ".htm", "text/html; charset=utf-8" },
  { ".css", "text/css; charset=utf-8" },
  { ".js", "text/javascript; charset=utf-8" },
  { ".mjs", "text/javascript; charset=utf-8" },
  { ".json", "application/json; charset=utf-8" },
  { ".xml", "application/xml; charset=utf-8" },
  { ".txt", "text/plain; charset=utf-8" },
  { ".csv", "text/csv; charset=utf-8" },
  { ".md", "text/markdown; charset=utf-8" },


  { ".png", "image/png" },
  { ".jpg", "image/jpeg" },
  { ".jpeg", "image/jpeg" },
  { ".gif", "image/gif" },
  { ".webp", "image/webp" },
  { ".svg", "image/svg+xml" },
  { ".ico", "image/x-icon" },
  { ".bmp", "image/bmp" },
  { ".avif", "image/avif" },


  { ".woff", "font/woff" },
  { ".woff2", "font/woff2" },
  { ".ttf", "font/ttf" },
  { ".otf", "font/otf" },
  { ".eot", "application/vnd.ms-fontobject" },


  { ".mp3", "audio/mpeg" },
  { ".mp4", "video/mp4" },
  { ".webm", "video/webm" },
  { ".ogg", "audio/ogg" },
  { ".wav", "audio/wav" },


  { ".zip", "application/zip" },
  { ".gz", "application/gzip" },
  { ".tar", "application/x-tar" },


  { ".pdf", "application/pdf" },
  { ".wasm", "application/wasm" },

  { NULL, NULL }
};


static int
path_has_traversal (const char *path)
{
  const char *p = path;
  while (*p != '\0')
    {
      if (p[0] != '.')
        {
          while (*p != '\0' && *p != '/')
            p++;
          if (*p == '/')
            p++;
          continue;
        }


      if (p[1] == '.' && (p[2] == '/' || p[2] == '\0'))
        return 1;


      if (p[1] == '/')
        {
          p += 2;
          continue;
        }
      if (p[1] == '\0')
        {
          p += 1;
          continue;
        }


      while (*p != '\0' && *p != '/')
        p++;
      if (*p == '/')
        p++;
    }
  return 0;
}


static int
path_has_dotfile (const char *path)
{
  const char *p = path;
  while (*p != '\0')
    {
      if (*p == '.' && (p == path || *(p - 1) == '/'))
        return 1;
      p++;
    }
  return 0;
}

static int
validate_static_path (const char *path)
{
  if (path == NULL || path[0] == '\0')
    return 0;

  if (path[0] == '/')
    return 0;

  if (path_has_traversal (path))
    return 0;

  if (path_has_dotfile (path))
    return 0;

  return 1;
}

static int
path_is_within_directory (const char *path, const char *dir, size_t dir_len)
{
  if (path == NULL || dir == NULL || dir_len == 0)
    return 0;


  if (strncmp (path, dir, dir_len) != 0)
    return 0;

  return path[dir_len] == '\0' || path[dir_len] == '/';
}


static char *
format_http_date (time_t t, char *buf)
{
  struct tm tm;
  gmtime_r (&t, &tm);
  strftime (buf, HTTP_DATE_BUFFER_SIZE, "%a, %d %b %Y %H:%M:%S GMT", &tm);
  return buf;
}


static time_t
parse_http_date (const char *date_str)
{
  struct tm tm;

  if (date_str == NULL)
    return -1;

  memset (&tm, 0, sizeof (tm));


  if (strptime (date_str, "%a, %d %b %Y %H:%M:%S GMT", &tm) != NULL)
    return timegm (&tm);

  memset (&tm, 0, sizeof (tm));


  if (strptime (date_str, "%A, %d-%b-%y %H:%M:%S GMT", &tm) != NULL)
    return timegm (&tm);

  memset (&tm, 0, sizeof (tm));


  if (strptime (date_str, "%a %b %d %H:%M:%S %Y", &tm) != NULL)
    return timegm (&tm);

  return -1;
}


static int
handle_conditional_get (ServerConnection *conn,
                        const char *if_modified_since,
                        time_t file_mtime,
                        char *date_buf,
                        char *last_modified_buf)
{
  time_t if_modified_time;

  if (if_modified_since == NULL)
    return 0;

  if_modified_time = parse_http_date (if_modified_since);
  if (if_modified_time <= 0)
    return 0;

  if (file_mtime > if_modified_time)
    return 0;


  conn->response_status = 304;
  conn->response_body = NULL;
  conn->response_body_len = 0;
  SocketHTTP_Headers_set (
      conn->response_headers, "Date", format_http_date (time (NULL), date_buf));
  SocketHTTP_Headers_set (conn->response_headers,
                          "Last-Modified",
                          format_http_date (file_mtime, last_modified_buf));
  return 1;
}


static const char *
get_mime_type (const char *file_path)
{
  const char *ext;
  size_t path_len;
  size_t ext_len;

  if (file_path == NULL)
    return "application/octet-stream";

  ext = strrchr (file_path, '.');
  if (ext == NULL)
    return "application/octet-stream";

  path_len = strlen (file_path);
  ext_len = path_len - (size_t)(ext - file_path);


  for (int i = 0; mime_types[i].extension != NULL; i++)
    {
      if (strlen (mime_types[i].extension) == ext_len
          && strcasecmp (ext, mime_types[i].extension) == 0)
        {
          return mime_types[i].mime_type;
        }
    }

  return "application/octet-stream";
}


static int
parse_range_header (const char *range_str,
                    off_t file_size,
                    off_t *start,
                    off_t *end)
{
  const char *p;
  char *endptr;
  long long val;

  if (range_str == NULL || file_size <= 0)
    return 0;


  if (strncmp (range_str, RANGE_HEADER_PREFIX, STRLEN_LIT (RANGE_HEADER_PREFIX))
      != 0)
    return 0;

  p = range_str + STRLEN_LIT (RANGE_HEADER_PREFIX);


  while (*p == ' ')
    p++;


  if (*p == '-')
    {
      p++;
      val = strtoll (p, &endptr, 10);
      if (endptr == p || val <= 0)
        return 0;
      *start = (file_size > val) ? (file_size - val) : 0;
      *end = file_size - 1;
      goto validate;
    }


  val = strtoll (p, &endptr, 10);
  if (endptr == p || val < 0)
    return 0;
  *start = (off_t)val;

  if (*endptr != '-')
    return 0;

  p = endptr + 1;


  if (*p == '\0' || *p == ',')
    {
      *end = file_size - 1;
      goto validate;
    }


  val = strtoll (p, &endptr, 10);
  if (endptr == p)
    return 0;
  *end = (off_t)val;

validate:


  if (*start >= file_size || *start > *end)
    return 0;


  if (*end >= file_size)
    *end = file_size - 1;

  return 1;
}


static int
is_sendfile_retry_error (int err)
{
  return (err == EAGAIN || err == EWOULDBLOCK || err == EINTR);
}


StaticRoute *
server_find_static_route (SocketHTTPServer_T server, const char *path)
{
  StaticRoute *route;
  StaticRoute *best = NULL;
  size_t best_len = 0;

  if (path == NULL)
    return NULL;


  for (route = server->static_routes; route != NULL; route = route->next)
    {
      if (strncmp (path, route->prefix, route->prefix_len) == 0
          && route->prefix_len > best_len)
        {
          best = route;
          best_len = route->prefix_len;
        }
    }

  return best;
}


static int
static_file_resolve_path (const StaticRoute *route,
                          const char *file_path,
                          char *resolved_path,
                          size_t resolved_path_size,
                          struct stat *st)
{
  char full_path[HTTPSERVER_STATIC_MAX_PATH];

  (void)resolved_path_size;

  if (!validate_static_path (file_path))
    {
      SOCKET_LOG_WARN_MSG ("Rejected suspicious static path: %.100s",
                           file_path);
      return -1;
    }

  int path_len = snprintf (full_path,
                           sizeof (full_path),
                           "%s/%s",
                           route->resolved_directory,
                           file_path);
  if (path_len < 0 || (size_t)path_len >= sizeof (full_path))
    return -1;

  if (realpath (full_path, resolved_path) == NULL)
    return -1;

  if (!path_is_within_directory (
          resolved_path, route->resolved_directory, route->resolved_dir_len))
    {
      SOCKET_LOG_WARN_MSG ("Path traversal attempt blocked: %.100s", file_path);
      return -1;
    }

  if (stat (resolved_path, st) < 0)
    return -1;

  if (!S_ISREG (st->st_mode))
    return -1;

  return 0;
}


static void
static_file_set_headers (ServerConnection *conn,
                         const struct stat *st,
                         const char *mime_type,
                         int use_range,
                         off_t range_start,
                         off_t range_end)
{
  char date_buf[SOCKETHTTP_DATE_BUFSIZE];
  char last_modified_buf[SOCKETHTTP_DATE_BUFSIZE];
  char content_length_buf[32];
  char content_range_buf[SOCKETHTTP_CONTENT_RANGE_BUFSIZE];

  if (use_range)
    {
      conn->response_status = 206;
      snprintf (content_range_buf,
                sizeof (content_range_buf),
                "bytes %ld-%ld/%ld",
                (long)range_start,
                (long)range_end,
                (long)st->st_size);
      SocketHTTP_Headers_set (
          conn->response_headers, "Content-Range", content_range_buf);
      snprintf (content_length_buf,
                sizeof (content_length_buf),
                "%ld",
                (long)(range_end - range_start + 1));
    }
  else
    {
      conn->response_status = 200;
      snprintf (content_length_buf,
                sizeof (content_length_buf),
                "%ld",
                (long)st->st_size);
    }

  SocketHTTP_Headers_set (conn->response_headers, "Content-Type", mime_type);
  SocketHTTP_Headers_set (
      conn->response_headers, "Content-Length", content_length_buf);
  SocketHTTP_Headers_set (conn->response_headers,
                          "Last-Modified",
                          format_http_date (st->st_mtime, last_modified_buf));
  SocketHTTP_Headers_set (
      conn->response_headers, "Date", format_http_date (time (NULL), date_buf));
  SocketHTTP_Headers_set (conn->response_headers, "Accept-Ranges", "bytes");
}

static int
handle_unsatisfiable_range (ServerConnection *conn, off_t file_size)
{
  char content_range_buf[SOCKETHTTP_CONTENT_RANGE_BUFSIZE];

  conn->response_status = 416;
  snprintf (content_range_buf,
            sizeof (content_range_buf),
            "bytes */%ld",
            (long)file_size);
  SocketHTTP_Headers_set (
      conn->response_headers, "Content-Range", content_range_buf);
  conn->response_body = NULL;
  conn->response_body_len = 0;
  return 1;
}

static int
open_and_verify_file (const char *resolved_path, struct stat *st)
{
  int fd;
  struct stat st_verify;

#ifdef O_NOFOLLOW
  fd = open (resolved_path, O_RDONLY | O_NOFOLLOW);
#else
  fd = open (resolved_path, O_RDONLY);
#endif
  if (fd < 0)
    return -1;

  if (fstat (fd, &st_verify) < 0 || !S_ISREG (st_verify.st_mode))
    {
      close (fd);
      return -1;
    }

  if (st_verify.st_dev != st->st_dev || st_verify.st_ino != st->st_ino)
    {
      close (fd);
      return -1;
    }

  st->st_size = st_verify.st_size;
  return fd;
}

static int
send_response_headers (SocketHTTPServer_T server, ServerConnection *conn)
{
  char header_buf[HTTPSERVER_RESPONSE_HEADER_BUFFER_SIZE];
  SocketHTTP_Response response;

  memset (&response, 0, sizeof (response));
  response.version = HTTP_VERSION_1_1;
  response.status_code = conn->response_status;
  response.headers = conn->response_headers;

  ssize_t header_len = SocketHTTP1_serialize_response (
      &response, header_buf, sizeof (header_buf));
  if (header_len < 0
      || connection_send_data (server, conn, header_buf, (size_t)header_len)
             < 0)
    return -1;

  conn->response_headers_sent = 1;
  return 0;
}

static int
sendfile_transfer (ServerConnection *conn, int fd, off_t start, off_t end)
{
  off_t offset = start;
  size_t remaining = (size_t)(end - start + 1);

  while (remaining > 0)
    {
      ssize_t sent
          = sendfile (Socket_fd (conn->socket), fd, &offset, remaining);

      if (sent < 0)
        {
          if (is_sendfile_retry_error (errno))
            continue;
          return -1;
        }

      if (sent == 0)
        break;

      remaining -= (size_t)sent;
      SocketMetrics_counter_add (SOCKET_CTR_HTTP_SERVER_BYTES_SENT,
                                 (uint64_t)sent);
    }

  return 0;
}


int
server_serve_static_file (SocketHTTPServer_T server,
                          ServerConnection *conn,
                          StaticRoute *route,
                          const char *file_path)
{
  char resolved_path[HTTPSERVER_STATIC_MAX_PATH];
  char date_buf[SOCKETHTTP_DATE_BUFSIZE];
  char last_modified_buf[SOCKETHTTP_DATE_BUFSIZE];
  struct stat st;
  const char *mime_type;
  const char *if_modified_since;
  const char *range_header;
  off_t range_start = 0;
  off_t range_end = 0;
  int use_range = 0;
  int fd = -1;
  int result = 0;

  if (static_file_resolve_path (
          route, file_path, resolved_path, sizeof (resolved_path), &st)
      < 0)
    return 0;

  mime_type = get_mime_type (resolved_path);

  if_modified_since
      = SocketHTTP_Headers_get_n (conn->request->headers,
                                  "If-Modified-Since",
                                  STRLEN_LIT ("If-Modified-Since"));
  if (handle_conditional_get (
          conn, if_modified_since, st.st_mtime, date_buf, last_modified_buf))
    return 1;

  range_header = SocketHTTP_Headers_get_n (
      conn->request->headers, "Range", STRLEN_LIT ("Range"));
  if (range_header != NULL && conn->request->method == HTTP_METHOD_GET)
    {
      if (!parse_range_header (
              range_header, st.st_size, &range_start, &range_end))
        return handle_unsatisfiable_range (conn, st.st_size);
      use_range = 1;
    }

  fd = open_and_verify_file (resolved_path, &st);
  if (fd < 0)
    return 0;

  if (!use_range)
    {
      range_start = 0;
      range_end = st.st_size - 1;
    }
  static_file_set_headers (
      conn, &st, mime_type, use_range, range_start, range_end);

  if (conn->request->method == HTTP_METHOD_HEAD)
    {
      conn->response_body = NULL;
      conn->response_body_len = 0;
      result = 1;
      goto cleanup;
    }

  if (send_response_headers (server, conn) < 0)
    {
      result = -1;
      goto cleanup;
    }

  if (sendfile_transfer (conn, fd, range_start, range_end) < 0)
    {
      result = -1;
      goto cleanup;
    }

  conn->response_finished = 1;
  conn->response_body = NULL;
  conn->response_body_len = 0;
  result = 1;

cleanup:
  if (fd >= 0)
    close (fd);

  return result;
}

int
SocketHTTPServer_add_static_dir (SocketHTTPServer_T server,
                                 const char *prefix,
                                 const char *directory)
{
  char resolved[HTTPSERVER_STATIC_MAX_PATH];
  struct stat st;
  StaticRoute *route;

  assert (server != NULL);
  assert (prefix != NULL);
  assert (directory != NULL);


  if (prefix[0] != '/')
    {
      HTTPSERVER_ERROR_MSG ("Static prefix must start with '/': %s", prefix);
      RAISE_HTTPSERVER_ERROR (SocketHTTPServer_Failed);
      return -1;
    }


  if (stat (directory, &st) < 0 || !S_ISDIR (st.st_mode))
    {
      HTTPSERVER_ERROR_FMT ("Static directory not accessible: %s", directory);
      RAISE_HTTPSERVER_ERROR (SocketHTTPServer_Failed);
      return -1;
    }


  if (realpath (directory, resolved) == NULL)
    {
      HTTPSERVER_ERROR_FMT ("Cannot resolve static directory: %s", directory);
      RAISE_HTTPSERVER_ERROR (SocketHTTPServer_Failed);
      return -1;
    }


  route = malloc (sizeof (*route));
  if (route == NULL)
    {
      HTTPSERVER_ERROR_MSG ("Failed to allocate static route");
      RAISE_HTTPSERVER_ERROR (SocketHTTPServer_Failed);
      return -1;
    }

  route->prefix = strdup (prefix);
  route->directory = strdup (directory);
  route->resolved_directory = strdup (resolved);

  if (route->prefix == NULL || route->directory == NULL
      || route->resolved_directory == NULL)
    goto cleanup;

  route->prefix_len = strlen (prefix);
  route->resolved_dir_len = strlen (resolved);
  route->next = server->static_routes;
  server->static_routes = route;

  SOCKET_LOG_INFO_MSG ("Added static route: %s -> %s", prefix, directory);

  return 0;

cleanup:
  free (route->prefix);
  free (route->directory);
  free (route->resolved_directory);
  free (route);
  HTTPSERVER_ERROR_MSG ("Failed to allocate static route strings");
  RAISE_HTTPSERVER_ERROR (SocketHTTPServer_Failed);
  return -1;
}
