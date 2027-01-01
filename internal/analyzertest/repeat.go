package analyzertest

import "strings"

// RepeatLines returns the source with 30 lines for each line that ends with the comment "// 30 times". A search that follows each way to the
// first value of a variable then has no end:
//
//	n += n // 30 times
func RepeatLines(source string) string {
	var b strings.Builder
	for line := range strings.Lines(source) {
		count := 1
		if code, ok := strings.CutSuffix(line, " // 30 times\n"); ok {
			line, count = code+"\n", 30
		}
		b.WriteString(strings.Repeat(line, count))
	}
	return b.String()
}
