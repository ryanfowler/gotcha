package trimcutset

import (
	"bytes"
	str "strings"
)

const scheme = "https://"

func Fixed(s string, b []byte) {
	_ = str.TrimRight(s, ".json")                       // want "use TrimSuffix"
	_ = str.TrimLeft(s /* the scheme */, scheme)        // want "use TrimPrefix"
	_ = str.TrimLeft(str.TrimRight(s, ".git"), "/api/") // want "use TrimSuffix" "use TrimPrefix"
	b = bytes.TrimRight(b, "_test")                     // want "use TrimSuffix"
	b = bytes.TrimLeft(b, scheme)                       // want "use TrimPrefix"
	_ = b
}

// NotFixed uses a variable with the function, or a different type with the name byte.
func NotFixed(s string, b []byte) {
	trim := str.TrimRight
	_ = trim(s, ".json") // want "use TrimSuffix"
	type byte string
	_ = bytes.TrimRight(b, ".json") // want "use TrimSuffix"
	_ = byte("")
}
