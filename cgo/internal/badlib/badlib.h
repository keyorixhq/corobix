#ifndef BADLIB_H
#define BADLIB_H
#include <stddef.h>

/* Every planted bug has a *_bad function and a fixed *_ok twin.
 * The twins are the controls: an oracle must stay quiet on them. */

/* 1. heap overflow by one byte */
int bl_heap_overflow_bad(const char *s, size_t n);
int bl_heap_overflow_ok(const char *s, size_t n);
/* 2. use after free */
int bl_uaf_bad(void);
int bl_uaf_ok(void);
/* 3. leak per call (256 bytes) */
int bl_leak_bad(void);
int bl_leak_ok(void);
/* 4. integer width at the boundary: report the length C saw */
long long bl_len32(const void *p, int n);
long long bl_len16(const void *p, unsigned short n);
long long bl_len64(const void *p, size_t n);
/* 5. NUL: path check done on the C string */
int bl_path_safe(const char *s);
/* 6. non-reentrant global: returns pointer to a static buffer */
const char *bl_fmt_id_bad(int id);
int bl_fmt_id_ok(int id, char *buf, size_t n);
/* 7. process death */
int bl_parse_abort_bad(const char *s);
int bl_parse_abort_ok(const char *s);
int bl_exit_bad(int code);
int bl_segv_bad(void);
int bl_ub_bad(int x);  /* signed overflow */
int bl_ub_ok(int x);
/* 8. signal handlers */
void bl_install_bad_handler(void);  /* replaces SIGSEGV handler, no SA_ONSTACK */
void bl_install_onstack_handler(void); /* SIGUSR2 handler with SA_ONSTACK */
/* 9. blocking call, for thread exhaustion */
void bl_block_ms(int ms);
/* 10. callbacks: C acquires a resource, calls Go, releases after */
typedef int (*bl_cb)(int);
int bl_with_callback_bad(bl_cb cb, int x); /* releases after cb: skipped if Go unwinds */
int bl_live_resources(void);
void bl_reset_resources(void);
int bl_reenter(bl_cb cb, int depth);

#endif
