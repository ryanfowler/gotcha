package trimcutset

import . "strings"

func NotFixedDot(s string) string {
	return TrimRight(s, ".json") // want "use TrimSuffix"
}
