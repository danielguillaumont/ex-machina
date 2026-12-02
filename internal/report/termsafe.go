package report

import (
	"reflect"
	"strings"
	"unicode"
)

// TerminalSafe makes a tenant-controlled string safe to print to a
// terminal or a CI log. Anyone who can name a group, user or app controls
// these strings, so:
//   - newlines, carriage returns and tabs become spaces: a name cannot start
//     a line of its own (a fake finding, or a GitHub Actions "::command::");
//   - other control characters (ESC for ANSI and OSC sequences, BEL, DEL,
//     C1 codes) and Unicode bidirectional controls become U+FFFD, so a name
//     cannot clear the screen, recolor text, add hyperlinks or reorder what
//     is displayed.
func TerminalSafe(s string) string {
	clean := true
	for _, r := range s {
		if unsafeRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unsafeRune(r):
			b.WriteRune(unicode.ReplacementChar)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	switch {
	case unicode.IsControl(r):
		return true
	case r == unicode.ReplacementChar:
		return false
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return true
	}
	return false
}

// terminalCopy returns a deep copy of *v with every string passed through
// TerminalSafe. The renderers print from the copy, so the report itself
// (written as JSON, HTML and SARIF too) keeps the tenant's data as it is.
func terminalCopy[T any](v *T) *T {
	if v == nil {
		return nil
	}
	out := cleanValue(reflect.ValueOf(v).Elem())
	p := reflect.New(out.Type())
	p.Elem().Set(out)
	return p.Interface().(*T)
}

func cleanValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.String:
		out := reflect.New(v.Type()).Elem()
		out.SetString(TerminalSafe(v.String()))
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		p := reflect.New(v.Type().Elem())
		p.Elem().Set(cleanValue(v.Elem()))
		return p
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cleanValue(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cleanValue(v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			out.SetMapIndex(cleanValue(it.Key()), cleanValue(it.Value()))
		}
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v) // unexported fields are copied as they are
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(cleanValue(v.Field(i)))
			}
		}
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(cleanValue(v.Elem()))
		return out
	}
	return v
}
