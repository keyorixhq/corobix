package lib

// Same does not change.
func Same(b []byte) int { return len(b) }

// Edited changes its body.
func Edited(b []byte) int {
	return len(b) + 1
}

// Gone is removed in the other version.
func Gone() int { return 1 }

// CommentOnly differs only in a comment and in layout.
func CommentOnly(b []byte) int {
	// the old comment
	return len(b) * 2
}

type T struct{}

func (t *T) Method() int { return 1 }
