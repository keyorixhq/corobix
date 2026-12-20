package oraclekit

import (
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Render returns a canonical text rendering of a decoded value for use as an
// Equal function or as Result.Value: maps print with sorted entries, NaN equals
// NaN, big.Int and time.Time compare by value (time in UTC), nil and empty
// slices of the same zero big.Int do not differ, and struct types print by
// unqualified name so the same type from two module versions renders alike.
// Only exported struct fields count.
//
// It does NOT distinguish a nil slice from an empty one, ignores unexported
// state, and treats a pointer and its target as equal; cycles are not
// supported (a self-referencing value would not terminate).
func Render(v any) string { return render(reflect.ValueOf(v)) }

// SameValue reports whether Render(a) == Render(b).
func SameValue(a, b any) bool { return Render(a) == Render(b) }

func render(v reflect.Value) string {
	if !v.IsValid() {
		return "nil"
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return "nil"
		}
		return render(v.Elem())
	case reflect.Slice, reflect.Array:
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = render(v.Index(i))
		}
		return "[" + strings.Join(parts, ",") + "]"
	case reflect.Map:
		parts := make([]string, 0, v.Len())
		for _, k := range v.MapKeys() {
			parts = append(parts, render(k)+":"+render(v.MapIndex(k)))
		}
		sort.Strings(parts)
		return "{" + strings.Join(parts, ",") + "}"
	case reflect.Struct:
		if v.CanInterface() {
			switch x := v.Interface().(type) {
			case big.Int:
				return "big:" + x.String()
			case time.Time:
				return "time:" + x.UTC().Format(time.RFC3339Nano)
			}
		}
		var parts []string
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				parts = append(parts, render(v.Field(i)))
			}
		}
		return v.Type().Name() + "(" + strings.Join(parts, ",") + ")"
	}
	if v.CanInterface() {
		return fmt.Sprintf("%T:%v", v.Interface(), v.Interface())
	}
	return fmt.Sprintf("%v", v)
}
