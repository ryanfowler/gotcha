package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTimeLayout(t *testing.T) {
	t.Parallel()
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
	_ = t.Format("ADDED 2006-01-02")
	_ = t.Format(s)
}
`)
}

func TestDecimalFileMode(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDecimalFileMode, `package p

import (
	"io/fs"
	"os"
)

func Bad(data []byte) {
	os.OpenFile("a", os.O_CREATE|os.O_RDWR, 666) // want "the file mode 666 is a decimal number"
	os.WriteFile("a", data, 644)     // want "the file mode 644 is a decimal number, and it is equal to the octal mode 01204; write 0644"
	os.MkdirAll("b", 755)            // want "write 0755"
	os.Chmod("c", os.FileMode(600))  // want "write 0600"
	func() { os.Mkdir("d", 777) }()  // want "write 0777"
}

func Good(data []byte) {
	os.WriteFile("a", data, 0644)
	os.OpenFile("a", os.O_RDONLY, 644) // the mode has no effect
	os.WriteFile("a", data, 0o600)
	os.WriteFile("a", data, 420)
	os.Chmod("c", fs.ModePerm)
	println(644)
}
`)
}

func TestAppendAfterZeros(t *testing.T) {
	t.Parallel()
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

func BadMap(users map[string]user) []string {
	names := make([]string, len(users))
	for name := range users {
		names = append(names, name) // want "the slice starts with empty elements"
	}
	return names
}

// GoodPrefix has no owner for the first names.
func GoodPrefix(admins []string, users []user) ([]string, []int) {
	names := admins
	owners := make([]int, len(admins))
	for i, u := range users {
		names = append(names, u.name)
		owners = append(owners, i)
	}
	return names, owners
}

func GoodEmptyMap(names []string) []string {
	seen := make(map[string]bool, len(names))
	unique := make([]string, len(seen))
	for _, name := range names {
		if !seen[name] {
			unique = append(unique, name)
			seen[name] = true
		}
	}
	return unique
}

func BadFullMap(names []string) []string {
	seen := make(map[string]bool)
	for _, name := range names {
		seen[name] = true
	}
	unique := make([]string, len(seen))
	for name := range seen {
		unique = append(unique, name) // want "gives a slice with empty elements"
	}
	return unique
}

func GoodPrefixCopy(admins []string, users []user) ([]string, []int) {
	owners := make([]int, len(admins)) // 0 for an administrator
	names := make([]string, len(admins))
	copy(names, admins)
	for i, u := range users {
		names = append(names, u.name)
		owners = append(owners, i+1)
	}
	return names, owners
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
	t.Parallel()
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

func BadLiteral(in []int) []int {
	out := []int{}
	copy(out, in) // want "the target of copy has the length 0"
	return out
}

func Good(in []int) []int {
	out := make([]int, len(in))
	copy(out, in)
	return out
}

func GoodAppendsAll(lines []string) []string {
	var names []string
	copy(names, lines)
	for _, line := range lines {
		if line != "" {
			names = append(names, line)
		}
	}
	return names
}

func BadOtherTarget(lines []string) (names, other []string) {
	copy(names, lines) // want "copies nothing"
	for _, line := range lines {
		other = append(other, line)
	}
	return names, other
}
`)
}

func TestOtherSliceSort(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOtherSliceSort, `package p

import (
	"slices"
	"sort"
)

type user struct{ age int }

type group struct{ all, active []user }

func Bad(users []user) []user {
	sorted := slices.Clone(users)
	sort.Slice(sorted, func(i, j int) bool {
		return users[i].age < users[j].age // want "the sort moves the elements of sorted, but this function compares the elements of users"
	})
	return sorted
}

func BadField(g *group) {
	sort.SliceStable(g.active, func(i, j int) bool {
		return g.all[i].age < g.all[j].age // want "the sort moves the elements of g.active"
	})
}

func Good(users []user) {
	sort.Slice(users, func(i, j int) bool { return users[i].age < users[j].age })
}

func GoodSameArray(g *group) {
	list := g.all[1:]
	sort.Slice(g.all, func(i, j int) bool { return list[i].age < list[j].age })
}

// GoodShuffle sorts by random numbers to mix the text.
func GoodShuffle(text, random []byte) {
	sort.Slice(text, func(i, j int) bool { return random[i] < random[j] })
}

// GoodIndexes sorts the indexes of the users.
func GoodIndexes(users []user, indexes []int) {
	sort.Slice(indexes, func(i, j int) bool { return users[indexes[i]].age < users[indexes[j]].age })
}
`)
}

func TestLostFraction(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleLostFraction, `package p

import (
	"math"
	"math/rand"
	"time"
)

func BadRandom() time.Duration {
	return time.Duration(rand.Float64()) * time.Second // want "its conversion to an integer is always 0"
}

type config struct {
	Timeout   float64
	ExpiresIn float64
}

func BadSetting(c *config) time.Duration {
	return time.Duration(c.Timeout) * time.Second // want "Timeout is a floating-point number"
}

func BadParameter(interval float32) time.Duration {
	return time.Minute * time.Duration(interval) // want "interval is a floating-point number"
}

func formatSeconds(seconds float64) string {
	return (time.Duration(seconds) * time.Second).String()
}

func GoodSplit(seconds float64) time.Duration {
	rest := time.Duration((seconds - math.Floor(seconds)) * float64(time.Second))
	return time.Duration(seconds)*time.Second + rest
}

func GoodSetting(c *config, delay int, wait float64) []time.Duration {
	return []time.Duration{
		time.Duration(c.Timeout * float64(time.Second)),
		time.Duration(c.ExpiresIn) * time.Second,
		time.Duration(delay) * time.Second,
		time.Duration(wait) * time.Millisecond,
	}
}

func BadRandomSource(r *rand.Rand, n int) int {
	return int(r.Float32()) * n // want "its conversion to an integer is always 0"
}

func GoodRandomRound() int {
	return int(math.Round(rand.Float64()))
}

func GoodRandom(n int) (int, time.Duration) {
	return int(rand.Float64() * float64(n)), time.Duration(rand.Float64() * float64(time.Second))
}

func BadCeil(total, size int) int {
	return int(math.Ceil(float64(total / size))) // want "the division of two integers has no fraction, so math.Ceil gets a number without a fraction, and has no effect"
}

func BadVariable(total int64) float64 {
	pages := total / 20 // want "math.Round gets a number without a fraction"
	return math.Round(float64(pages))
}

func BadPercent(done, total int) float64 {
	return float64(done/total) * 100 // want "the percentage is a multiple of 100"
}

func BadIntegers(done, total int) int {
	return done / total * 100 // want "the percentage is a multiple of 100"
}

func Good(done, total int) (int, float64, float64) {
	return done * 100 / total, float64(done) / float64(total) * 100, math.Ceil(float64(done) / float64(total))
}

func BadDuration(d time.Duration) int {
	return int(math.Round(float64(d.Milliseconds() / 1000))) // want "math.Round gets a number without a fraction"
}

func GoodClock(t time.Time) (float64, int) {
	return math.Round(float64(t.UnixMilli() / 1000)), int(math.Round(float64(t.Nanosecond() / 1000)))
}

type queue struct{ n int }

func (q queue) Size() int { return q.n }

func BadOtherRemainder(a, b queue, page int) (int, int) {
	return int(math.Ceil(float64(a.Size() / page))), b.Size() % page // want "math.Ceil gets a number without a fraction"
}

func GoodPacks(items, packSize int) (cents int) {
	return items / packSize * 100
}

func GoodRemainder(total int64, size int, count func(*int64)) float64 {
	count(&total)
	pages := math.Ceil(float64(int(total) / size))
	if int(total)%size > 0 {
		pages++
	}
	return pages
}

// GoodStep rounds a number to a multiple of 100.
func GoodStep(n int, d time.Duration) (int, float64) {
	return n / 100 * 100, math.Floor(float64(d / time.Second))
}
`)
}

func TestRandomMissesLast(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleRandomMissesLast, `package p

import (
	"math/rand"
	"strings"
)

const letters = "abc"

func Bad(names []string) string {
	return names[rand.Intn(len(names)-1)] // want "the index is never that of the last element, and the call panics if the list has one element"
}

func BadVariable(r *rand.Rand, names []string) string {
	i := r.Int63n(int64(len(names) - 1)) // want "never that of the last element"
	return names[i]
}

func BadText(s string) byte {
	return s[rand.Intn(len(s)-1)] // want "never that of the last element"
}

func Good(names []string) string {
	return names[rand.Intn(len(names))]
}

// GoodNeighbor needs an element that has a next element.
func GoodNeighbor(names []string) {
	i := rand.Intn(len(names) - 1)
	names[i], names[i+1] = names[i+1], names[i]
}

// GoodSwap moves a different element to the end.
func GoodSwap(names []string) {
	i := rand.Intn(len(names) - 1)
	names[i], names[len(names)-1] = names[len(names)-1], names[i]
}

// GoodOther gives the last element, and one of the others.
func GoodOther(names []string) (string, string) {
	return names[rand.Intn(len(names)-1)], names[len(names)-1]
}

// GoodCaptured ignores the empty text after the last newline.
func GoodCaptured(text string) func() string {
	lines := strings.Split(text, "\n")
	return func() string { return lines[rand.Intn(len(lines)-1)] }
}

// GoodLines ignores the empty text after the last newline.
func GoodLines(text string) string {
	lines := strings.Split(text, "\n")
	return lines[rand.Intn(len(lines)-1)]
}
`)
}

func TestSwappedErrorTarget(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSwappedErrorTarget, `package p

import (
	"context"
	"errors"
	"io"
)

var ErrGone = errors.New("gone")

type failure struct{}

func (failure) Error() string { return "" }

func (failure) Is(err error) bool {
	return errors.Is(ErrGone, err) || func() bool { return errors.Is(ErrGone, err) }()
}

func Bad(get func() (int, error)) int {
	n, err := get()
	if errors.Is(ErrGone, err) { // want "the call looks for the error in the chain of ErrGone, so it is false if the error wraps ErrGone"
		return 0
	}
	return n
}

func BadParameter(err error) bool {
	return errors.Is(context.Canceled, err) // want "in the chain of Canceled"
}

func Good(err error) bool {
	return errors.Is(err, ErrGone) || errors.Is(ErrGone, io.EOF)
}

func GoodTarget(target error) bool {
	return errors.Is(ErrGone, target)
}
`)
}

func TestCommandWithArguments(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleCommandWithArguments, `package p

import (
	"context"
	"os/exec"
)

func Bad(ctx context.Context) {
	exec.Command("git status").Run()                      // want "no program has the name \"git status\""
	exec.CommandContext(ctx, "/bin/ls -la", "/tmp").Run() // want "no program has the name \"/bin/ls -la\""
	exec.Command("/usr/bin/git -C /tmp status").Run()     // want "no program has the name \"/usr/bin/git -C /tmp status\""
	exec.Command("/usr/bin/app --config=/etc/a.conf").Run() // want "no program has the name \"/usr/bin/app --config=/etc/a.conf\""
}

func Good(name string) {
	exec.Command("git", "status").Run()
	exec.Command("sh", "-c", "git status").Run()
	exec.Command("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--headless").Run()
	exec.Command("/Applications/My App - Beta.app/Contents/MacOS/app").Run()
	exec.Command("/Applications/My App -Beta.app/Contents/MacOS/app").Run()
	exec.Command("C:\\Program Files\\My App - Beta\\app.exe").Run()
	exec.Command("C:\\Program Files\\Git\\git.exe").Run()
	exec.Command("Music Player", "--update").Run()
	exec.Command(name).Run()
}
`)
}
