/*
 * framer: report how llhttp frames a byte stream of HTTP/1.x requests.
 *
 * Reads the whole stream from the file given as argv[1] (or stdin), parses it
 * with llhttp in HTTP_REQUEST mode with default (non-lenient) settings, and
 * prints one JSON object on stdout:
 *
 *   {"impl":"llhttp","messages":[{"method":..,"target":..,"headers":[[k,v],..],
 *    "trailers":[[k,v],..],"body_len":N,"body_hex":"..","chunked":0|1,
 *    "upgrade":0|1}],
 *    "error":null|{"code":N,"name":"..","reason":"..","offset":N},
 *    "consumed":N,"input_len":N,"incomplete":0|1,"truncated":0|1}
 *
 * Only complete messages are listed. "trailers" holds the fields after a
 * chunked body, kept apart from the header section. "consumed" is the number
 * of bytes llhttp parsed: input_len when it read everything, the error
 * offset on an error, and the end of the upgrade/CONNECT request when it
 * stopped there (the bytes after it are tunnel data llhttp does not parse).
 * body_len is the full body length; body_hex holds at most MAX_BODY bytes.
 * "truncated" is 1 when any field, header list, body copy or message list
 * hit its limit, so a consumer never mistakes a cut record for the parse.
 * Bytes outside printable ASCII are written as \u00XX (one code point per
 * byte), so strings map back to the exact bytes.
 *
 * Tested against llhttp v6.0.6 (2022) through the current main branch.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "llhttp.h"

#define MAX_MSGS 64
#define MAX_HDRS 128
#define MAX_FIELD 8192
#define MAX_BODY 65536
#define MAX_INPUT (16 * 1024 * 1024)

typedef struct {
  char name[MAX_FIELD];
  size_t name_len;
  char value[MAX_FIELD];
  size_t value_len;
} header_t;

typedef struct {
  char method[32];
  char target[MAX_FIELD];
  size_t target_len;
  header_t headers[MAX_HDRS];
  size_t nheaders;
  size_t nhead; /* fields in the header section; the rest are trailers */
  int headers_done;
  unsigned char body[MAX_BODY];
  size_t body_len; /* bytes stored in body */
  size_t body_total; /* bytes seen by on_body */
  int chunked;
  int upgrade;
  int complete;
} msg_t;

/* Allocated on first use: a static array of MAX_MSGS records is ~140 MiB of
 * BSS, which LeakSanitizer scans on every exit (about 60% of the run time). */
static msg_t *msgs[MAX_MSGS];
static size_t nmsgs = 0;
static size_t dropped_msgs = 0; /* complete messages past MAX_MSGS */
static int last_was_value = 0;
static int skip_header = 0; /* header list full: ignore spans until next field */
static int truncated = 0;

static msg_t *cur(void) { return nmsgs ? msgs[nmsgs - 1] : NULL; }

static void append(char *dst, size_t *len, const char *at, size_t n) {
  size_t room = MAX_FIELD - *len;
  if (n > room) {
    n = room;
    truncated = 1;
  }
  memcpy(dst + *len, at, n);
  *len += n;
}

static int on_message_begin(llhttp_t *p) {
  (void)p;
  last_was_value = 0;
  skip_header = 0;
  if (nmsgs == MAX_MSGS) {
    /* Keep parsing so the error/offset still describe the whole stream. */
    truncated = 1;
    dropped_msgs++;
    return 0;
  }
  /* Reset only the bookkeeping: a full memset of msg_t (~2 MiB) per message
   * dominated the run time on long streams. */
  if (!msgs[nmsgs] && !(msgs[nmsgs] = malloc(sizeof(msg_t)))) return -1;
  msg_t *m = msgs[nmsgs++];
  m->method[0] = '\0';
  m->target_len = 0;
  m->nheaders = 0;
  m->nhead = 0;
  m->headers_done = 0;
  m->body_len = 0;
  m->body_total = 0;
  m->chunked = 0;
  m->upgrade = 0;
  m->complete = 0;
  return 0;
}

/* The message being parsed, or NULL once MAX_MSGS were stored. */
static msg_t *active(void) { return dropped_msgs ? NULL : cur(); }

static int on_url(llhttp_t *p, const char *at, size_t n) {
  (void)p;
  msg_t *m = active();
  if (m) append(m->target, &m->target_len, at, n);
  return 0;
}

static int on_header_field(llhttp_t *p, const char *at, size_t n) {
  (void)p;
  msg_t *m = active();
  if (!m) return 0;
  if (m->nheaders == 0 || last_was_value) {
    last_was_value = 0;
    if (m->nheaders == MAX_HDRS) {
      skip_header = 1;
      truncated = 1;
      return 0;
    }
    skip_header = 0;
    header_t *fresh = &m->headers[m->nheaders++];
    fresh->name_len = 0;
    fresh->value_len = 0;
  }
  if (skip_header) return 0;
  header_t *h = &m->headers[m->nheaders - 1];
  append(h->name, &h->name_len, at, n);
  return 0;
}

static int on_header_value(llhttp_t *p, const char *at, size_t n) {
  (void)p;
  msg_t *m = active();
  last_was_value = 1;
  if (!m || m->nheaders == 0 || skip_header) return 0;
  header_t *h = &m->headers[m->nheaders - 1];
  append(h->value, &h->value_len, at, n);
  return 0;
}

static int on_headers_complete(llhttp_t *p) {
  msg_t *m = active();
  /* Trailer fields after a chunked body always start a new entry. */
  last_was_value = 1;
  skip_header = 0;
  if (!m) return 0;
  m->nhead = m->nheaders;
  m->headers_done = 1;
  snprintf(m->method, sizeof(m->method), "%s",
           llhttp_method_name((llhttp_method_t)p->method));
  m->chunked = (p->flags & F_CHUNKED) ? 1 : 0;
  m->upgrade = p->upgrade ? 1 : 0;
  return 0;
}

static int on_body(llhttp_t *p, const char *at, size_t n) {
  (void)p;
  msg_t *m = active();
  if (!m) return 0;
  m->body_total += n;
  size_t room = MAX_BODY - m->body_len;
  if (n > room) {
    n = room;
    truncated = 1;
  }
  memcpy(m->body + m->body_len, at, n);
  m->body_len += n;
  return 0;
}

static int on_message_complete(llhttp_t *p) {
  (void)p;
  msg_t *m = active();
  if (m) m->complete = 1;
  return 0;
}

static void json_str(const char *s, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"' || c == '\\') {
      printf("\\%c", c);
    } else if (c < 0x20 || c >= 0x7f) {
      printf("\\u%04x", c);
    } else {
      putchar(c);
    }
  }
  putchar('"');
}

static void json_hex(const unsigned char *s, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++) printf("%02x", s[i]);
  putchar('"');
}

int main(int argc, char **argv) {
  FILE *f = argc > 1 ? fopen(argv[1], "rb") : stdin;
  if (!f) {
    perror("open");
    return 2;
  }
  size_t cap = 1 << 16, len = 0;
  char *data = malloc(cap);
  if (!data) {
    perror("malloc");
    return 2;
  }
  size_t r;
  while ((r = fread(data + len, 1, cap - len, f)) > 0) {
    len += r;
    if (len == cap) {
      if (cap > MAX_INPUT / 2) {
        fprintf(stderr, "input larger than %d bytes\n", MAX_INPUT);
        return 2;
      }
      char *grown = realloc(data, cap * 2);
      if (!grown) {
        perror("realloc");
        return 2;
      }
      data = grown;
      cap *= 2;
    }
  }
  if (ferror(f)) {
    perror("read");
    return 2;
  }
  if (f != stdin) fclose(f);

  llhttp_settings_t settings;
  llhttp_settings_init(&settings);
  settings.on_message_begin = on_message_begin;
  settings.on_url = on_url;
  settings.on_header_field = on_header_field;
  settings.on_header_value = on_header_value;
  settings.on_headers_complete = on_headers_complete;
  settings.on_body = on_body;
  settings.on_message_complete = on_message_complete;

  llhttp_t parser;
  llhttp_init(&parser, HTTP_REQUEST, &settings);
  llhttp_errno_t err = llhttp_execute(&parser, data, len);
  long offset = -1;
  if (err != HPE_OK) {
    const char *pos = llhttp_get_error_pos(&parser);
    offset = pos ? (long)(pos - data) : -1;
  }
  long consumed = err == HPE_OK ? (long)len : offset;

  printf("{\"impl\":\"llhttp\",\"messages\":[");
  size_t printed = 0;
  for (size_t i = 0; i < nmsgs; i++) {
    msg_t *m = msgs[i];
    if (!m->complete) continue;
    if (printed++) putchar(',');
    printf("{\"method\":");
    json_str(m->method, strlen(m->method));
    printf(",\"target\":");
    json_str(m->target, m->target_len);
    printf(",\"headers\":[");
    size_t nhead = m->headers_done ? m->nhead : m->nheaders;
    for (size_t h = 0; h < nhead; h++) {
      if (h) putchar(',');
      putchar('[');
      json_str(m->headers[h].name, m->headers[h].name_len);
      putchar(',');
      json_str(m->headers[h].value, m->headers[h].value_len);
      putchar(']');
    }
    printf("],\"trailers\":[");
    for (size_t h = nhead; h < m->nheaders; h++) {
      if (h > nhead) putchar(',');
      putchar('[');
      json_str(m->headers[h].name, m->headers[h].name_len);
      putchar(',');
      json_str(m->headers[h].value, m->headers[h].value_len);
      putchar(']');
    }
    printf("],\"body_len\":%zu,\"body_hex\":", m->body_total);
    json_hex(m->body, m->body_len);
    printf(",\"chunked\":%d,\"upgrade\":%d}", m->chunked, m->upgrade);
  }
  printf("],\"error\":");
  if (err == HPE_OK || err == HPE_PAUSED_UPGRADE) {
    printf("null");
  } else {
    const char *reason = llhttp_get_error_reason(&parser);
    printf("{\"code\":%d,\"name\":", (int)err);
    const char *name = llhttp_errno_name(err);
    json_str(name, strlen(name));
    printf(",\"reason\":");
    json_str(reason ? reason : "", reason ? strlen(reason) : 0);
    printf(",\"offset\":%ld}", offset);
  }
  int incomplete = (nmsgs > 0 && !dropped_msgs && !msgs[nmsgs - 1]->complete) ? 1 : 0;
  printf(",\"consumed\":%ld,\"input_len\":%zu", consumed, len);
  printf(",\"incomplete\":%d,\"truncated\":%d}\n", incomplete, truncated);
  for (size_t i = 0; i < nmsgs; i++) free(msgs[i]);
  free(data);
  return 0;
}
