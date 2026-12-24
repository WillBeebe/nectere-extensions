package engine

import (
	"fmt"
	"unicode/utf8"
)

func prepBoundedStr(s string, maxLen int) (bounded string, empty, tooLong, utf8OK bool) {
	empty = s == ""
	utf8OK = utf8.ValidString(s)
	tooLong = len(s) > maxLen
	if utf8OK && !tooLong {
		bounded = s
	}
	return bounded, empty, tooLong, utf8OK
}

func prepBoundedStrSlice(xs []string, maxElems, maxElemLen int) (out []string, tooMany, anyTooLong bool) {
	if len(xs) > maxElems {
		return nil, true, false
	}
	out = make([]string, 0, len(xs))
	for _, s := range xs {
		if !utf8.ValidString(s) || len(s) > maxElemLen {
			return nil, false, true
		}
		out = append(out, s)
	}
	return out, false, false
}

func fariInternalError(pkg, op string, err error) error {
	return fmt.Errorf("speculum-w5 %s.%s: %w", pkg, op, err)
}
