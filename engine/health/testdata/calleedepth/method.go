package cd

type R struct{ n int }

// Top, m1 and m2 name their receiver differently: each method's own variable is used
// for its own calls. other is not a call on the receiver and is never followed.
func (r *R) Top(p []byte) int { return r.m1(p) + helper(p) }

func (x *R) m1(p []byte) int { return x.m2(p) }

func (self R) m2(p []byte) int {
	if len(p) > r0 {
		return 1
	}
	return 0
}

const r0 = 1

// helper is a plain function; it calls a method on a value that is not its receiver.
func helper(p []byte) int {
	var r R
	return r.far(p)
}

func (r *R) far(p []byte) int {
	if len(p) > 100 {
		return 1
	}
	return 0
}
