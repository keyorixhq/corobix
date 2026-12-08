#include <stdint.h>

/* Edge-coverage runtime for the C code compiled with
 * -fsanitize-coverage=trace-pc-guard. No sanitizer runtime is needed: the
 * compiler calls these two hooks and we define them. The hooks themselves must
 * not be instrumented. */
#define MAXEDGES 65536
static uint32_t nedges;
static uint8_t hit[MAXEDGES];

__attribute__((no_sanitize("coverage")))
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
  if (start == stop || *start) return;
  for (uint32_t *g = start; g < stop && nedges < MAXEDGES - 1; g++) *g = ++nedges;
}

__attribute__((no_sanitize("coverage")))
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
  if (*guard) hit[*guard] = 1;
}

__attribute__((no_sanitize("coverage")))
void cov_reset(void) { for (uint32_t i = 0; i <= nedges; i++) hit[i] = 0; }

__attribute__((no_sanitize("coverage")))
uint32_t cov_count(void) { uint32_t n = 0; for (uint32_t i = 1; i <= nedges; i++) n += hit[i]; return n; }

__attribute__((no_sanitize("coverage")))
uint32_t cov_total(void) { return nedges; }

__attribute__((no_sanitize("coverage")))
void cov_copy(uint8_t *out) { for (uint32_t i = 1; i <= nedges; i++) out[i - 1] = hit[i]; }
