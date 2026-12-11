package main

import (
	"fmt"
	"math"
)

// logChoose is ln C(n,k).
func logChoose(n, k int) float64 {
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	return a - b - c
}

// pmf is P(X = k) for X ~ Bin(n, p).
func pmf(k, n int, p float64) float64 {
	if p <= 0 {
		if k == 0 {
			return 1
		}
		return 0
	}
	if p >= 1 {
		if k == n {
			return 1
		}
		return 0
	}
	return math.Exp(logChoose(n, k) + float64(k)*math.Log(p) + float64(n-k)*math.Log1p(-p))
}

// cdf is P(X <= k) for X ~ Bin(n, p).
func cdf(k, n int, p float64) float64 {
	s := 0.0
	for i := 0; i <= k && i <= n; i++ {
		s += pmf(i, n, p)
	}
	return math.Min(s, 1)
}

// ClopperPearson is the exact two-sided 95% interval for k successes in n
// trials (alpha/2 = 0.025 in each tail). n must be positive.
func ClopperPearson(k, n int) (lo, hi float64) {
	const half = 0.025
	if k > 0 {
		// lo: P(X >= k | p) = half, increasing in p.
		a, b := 0.0, 1.0
		for i := 0; i < 200; i++ {
			m := (a + b) / 2
			if 1-cdf(k-1, n, m) < half {
				a = m
			} else {
				b = m
			}
		}
		lo = (a + b) / 2
	}
	hi = 1
	if k < n {
		// hi: P(X <= k | p) = half, decreasing in p.
		a, b := 0.0, 1.0
		for i := 0; i < 200; i++ {
			m := (a + b) / 2
			if cdf(k, n, m) > half {
				a = m
			} else {
				b = m
			}
		}
		hi = (a + b) / 2
	}
	return lo, hi
}

// Rate is k of n. Its only text form includes n.
type Rate struct {
	K, N   int
	Lo, Hi float64
}

// NewRate builds a rate; with n == 0 there is no interval and no percentage.
func NewRate(k, n int) Rate {
	r := Rate{K: k, N: n}
	if n > 0 {
		r.Lo, r.Hi = ClopperPearson(k, n)
	}
	return r
}

// String is the only place a percentage is formatted: always "k/n" first.
func (r Rate) String() string {
	if r.N == 0 {
		return "n/a (n=0)"
	}
	return fmt.Sprintf("%d/%d = %.1f%% (95%% CI %.1f-%.1f%%, Clopper-Pearson)", r.K, r.N, 100*float64(r.K)/float64(r.N), 100*r.Lo, 100*r.Hi)
}

// McNemarExact is the two-sided exact p-value of the sign test on b and c
// discordant pairs (null: each discordant pair is equally likely either way).
func McNemarExact(b, c int) float64 {
	n := b + c
	if n == 0 {
		return 1
	}
	return math.Min(1, 2*cdf(min(b, c), n, 0.5))
}
