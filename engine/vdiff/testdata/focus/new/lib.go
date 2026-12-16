package lib

// Same does not change.
func Same(b []byte) int { return len(b) }

// Edited changes its body.
func Edited(b []byte) int {
	return len(b) + 2
}

// Fresh is new in the other version.
func Fresh() int { return 2 }

// CommentOnly differs only in comments and in layout (the doc comment too).
func CommentOnly(b []byte) int {
	/* a different comment */
	return len(b) * 2
}

type T struct{}

func (t *T) Method() int { return 2 }
