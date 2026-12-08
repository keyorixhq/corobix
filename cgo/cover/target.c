/* A small C parser with a bug hidden behind a four-byte magic. A blind fuzzer
 * needs about 2^32 tries to get past the checks; one that sees which C
 * branches it reached gets there byte by byte. */
int cov_target(const unsigned char *d, unsigned long n) {
  if (n < 5) return 0;
  if (d[0] != 'C') return 1;
  if (d[1] != 'G') return 2;
  if (d[2] != 'F') return 3;
  if (d[3] != 'Z') return 4;
  if (d[4] == '!') return 99; /* the "bug": stands in for a crash */
  return 5;
}
