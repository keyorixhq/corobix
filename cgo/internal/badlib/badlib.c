#include "badlib.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <signal.h>
#include <unistd.h>

int bl_heap_overflow_bad(const char *s, size_t n) {
  char *b = malloc(n ? n : 1);
  memset(b, 'a', n + 1); /* one byte past the allocation */
  int r = (int)(b[0] + (s ? s[0] : 0));
  free(b);
  return r;
}
int bl_heap_overflow_ok(const char *s, size_t n) {
  char *b = malloc(n + 1);
  memset(b, 'a', n + 1);
  int r = (int)(b[0] + (s ? s[0] : 0));
  free(b);
  return r;
}

int bl_uaf_bad(void) {
  volatile char *b = malloc(64);
  b[0] = 7;
  free((void *)b);
  return b[0]; /* read after free */
}
int bl_uaf_ok(void) {
  volatile char *b = malloc(64);
  b[0] = 7;
  int r = b[0];
  free((void *)b);
  return r;
}

static void *volatile leak_sink; /* makes the allocation escape, so the optimiser keeps it */
int bl_leak_bad(void) {
  char *b = malloc(256);
  for (int i = 0; i < 256; i++) b[i] = (char)(i * 31 + 7); /* not compressible to nothing */
  leak_sink = b;
  return b[0]; /* never freed */
}
int bl_leak_ok(void) {
  char *b = malloc(256);
  for (int i = 0; i < 256; i++) b[i] = (char)(i * 31 + 7);
  leak_sink = b;
  int r = b[0];
  leak_sink = NULL;
  free(b);
  return r;
}

long long bl_len32(const void *p, int n) { (void)p; return (long long)n; }
long long bl_len16(const void *p, unsigned short n) { (void)p; return (long long)n; }
long long bl_len64(const void *p, size_t n) { (void)p; return (long long)n; }

int bl_path_safe(const char *s) { return strstr(s, "..") == NULL; }

static char fmtbuf[64];
const char *bl_fmt_id_bad(int id) {
  snprintf(fmtbuf, sizeof fmtbuf, "id-%d", id);
  for (volatile int i = 0; i < 2000; i++) {} /* widen the race window */
  return fmtbuf;
}
int bl_fmt_id_ok(int id, char *buf, size_t n) { return snprintf(buf, n, "id-%d", id); }

int bl_parse_abort_bad(const char *s) {
  if (s[0] == '!') abort();
  return 0;
}
int bl_parse_abort_ok(const char *s) { return s[0] == '!' ? -1 : 0; }
int bl_exit_bad(int code) { exit(code); }
int bl_segv_bad(void) { *(volatile int *)0 = 1; return 0; }

void bl_install_bad_handler(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = SIG_DFL;      /* replaces the Go runtime's SIGSEGV handler */
  sa.sa_flags = 0;              /* and drops SA_ONSTACK */
  sigaction(SIGSEGV, &sa, NULL);
}
static void usr2(int sig) { (void)sig; }
void bl_install_onstack_handler(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = usr2;
  sa.sa_flags = SA_ONSTACK;
  sigaction(SIGUSR2, &sa, NULL);
}

void bl_block_ms(int ms) { usleep((useconds_t)ms * 1000); }

static int live;
int bl_with_callback_bad(bl_cb cb, int x) {
  live++;               /* acquire */
  int r = cb(x);        /* a Go panic here unwinds through this frame */
  live--;               /* release: skipped when Go unwinds */
  return r;
}
int bl_live_resources(void) { return live; }
void bl_reset_resources(void) { live = 0; }
int bl_reenter(bl_cb cb, int depth) { return depth <= 0 ? 0 : cb(depth - 1) + 1; }

#include <limits.h>
int bl_ub_bad(int x) { return x + 1; }
int bl_ub_ok(int x) { return x == INT_MAX ? x : x + 1; }
