package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTimeLayout(t *testing.T) {
	runRule(t, report.RuleTimeLayout, `package p

import "time"

func Bad(t time.Time, s string) {
	_ = t.Format("2006-01-02 03:04:05") // want "03 is the hour of a 12-hour clock, but the layout has no PM"
	_ = t.Format("2006-01-02 15:01:05") // want "01 is the month, and not the minute"
	_ = t.Format("20060102150105")      // want "01 is the month, and not the minute"
	_ = t.Format("15:04:06")            // want "the last number is not the second"
	_ = t.Format("yyyy-MM-dd")          // want "elements of a different language"
	_, _ = time.Parse("%Y-%m-%d", s)    // want "elements of a different language"
}

func Good(t time.Time, s string) {
	_ = t.Format("2006-01-02 15:04:05")
	_ = t.Format("20060102150405")
	_ = t.Format("2006-01-02 15:04:00")
	_ = t.Format("03:04 PM")
	_ = t.Format("3:04pm")
	_ = t.Format(time.Kitchen)
	_ = t.Format("Jan _2 15:04:05.000")
	_ = t.Format(s)
}
`)
}

func TestDecimalFileMode(t *testing.T) {
	runRule(t, report.RuleDecimalFileMode, `package p

import (
	"io/fs"
	"os"
)

func Bad(data []byte) {
	os.WriteFile("a", data, 644)     // want "the file mode 644 is a decimal number, and it is equal to the octal mode 01204; write 0644"
	os.MkdirAll("b", 755)            // want "write 0755"
	os.Chmod("c", os.FileMode(600))  // want "write 0600"
	func() { os.Mkdir("d", 777) }()  // want "write 0777"
}

func Good(data []byte) {
	os.WriteFile("a", data, 0644)
	os.WriteFile("a", data, 0o600)
	os.WriteFile("a", data, 420)
	os.Chmod("c", fs.ModePerm)
	println(644)
}
`)
}

func TestAppendAfterZeros(t *testing.T) {
	runRule(t, report.RuleAppendAfterZeros, `package p

type user struct{ name string }

func Bad(users []user) []string {
	names := make([]string, len(users))
	for _, u := range users {
		names = append(names, u.name) // want "make at p.go:6 gives a slice with empty elements, and this code adds the new elements after them"
	}
	return names
}

func BadConstant(in chan int) []int {
	out := make([]int, 10)
	for n := range in {
		if n > 0 {
			out = append(out, n) // want "the slice starts with empty elements"
		}
	}
	return out
}

func GoodCapacity(users []user) []string {
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.name)
	}
	return names
}

func GoodIndex(users []user, more []string) []string {
	names := make([]string, len(users))
	for i, u := range users {
		names[i] = u.name
	}
	for _, name := range more {
		names = append(names, name)
	}
	return names
}

func GoodCopy(names, more []string) []string {
	all := make([]string, len(names))
	copy(all, names)
	for _, name := range more {
		all = append(all, name)
	}
	return all
}

func GoodHeader(in chan byte) []byte {
	buf := make([]byte, 4)
	for b := range in {
		buf = append(buf, b)
	}
	return buf
}

func GoodFirst(in []int) []int {
	sums := make([]int, 1)
	for _, n := range in {
		sums = append(sums, sums[len(sums)-1]+n)
	}
	return sums
}

func GoodFilled(n int, fill func([]int), in []int) []int {
	out := make([]int, n)
	fill(out)
	for _, x := range in {
		out = append(out, x)
	}
	return out
}
`)
}

func TestCopyToEmpty(t *testing.T) {
	runRule(t, report.RuleCopyToEmpty, `package p

func Bad(in []int) []int {
	out := make([]int, 0, len(in))
	copy(out, in) // want "the target of copy has the length 0, so this call copies nothing"
	return out
}

func BadNil(in []int) []int {
	var out []int
	copy(out, in) // want "copies nothing"
	return out
}

func BadConstant(in []int) []int {
	out := make([]int, 0, 8)
	copy(out, in) // want "copies nothing"
	return out
}

func Good(in []int) []int {
	out := make([]int, len(in))
	copy(out, in)
	return out
}
`)
}
