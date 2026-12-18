package cd

// Target -> a -> b -> c; the only conditions are in c.
func Target(p []byte) int { return a(p) }

func a(p []byte) int { return b(p) }

func b(p []byte) int { return c(p) }

func c(p []byte) int {
	if len(p) > 2 {
		return 1
	}
	return 0
}

// Two reaches shared at depth 2 (through d1) and directly, so depth 1: it counts once.
func Two(p []byte) int { return d1(p) + shared(p) }

func d1(p []byte) int { return shared(p) }

func shared(p []byte) int {
	if len(p) < 4 {
		return 1
	}
	return 0
}

// Ping and Pong call each other; the condition is in Pong. Ping is the target.
func Ping(p []byte) int { return Pong(p) }

func Pong(p []byte) int {
	if len(p) == 9 {
		return 1
	}
	return Ping(p)
}

// Deep has a four-step chain with the condition at the end (depth 5 from the target).
func Deep(p []byte) int { return e1(p) }

func e1(p []byte) int { return e2(p) }

func e2(p []byte) int { return e3(p) }

func e3(p []byte) int { return e4(p) }

func e4(p []byte) int { return e5(p) }

func e5(p []byte) int {
	if len(p) >= 7 {
		return 1
	}
	return 0
}
