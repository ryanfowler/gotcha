package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// withSuccessCases lock a mutex two times if the path is not empty. The helper that gives the path also gives an error, and the code examines
// the error first. Thus one run of the helper must give both a path and no error.
var withSuccessCases = []pathCase{
	// The result of a call without an error.
	{name: "withsuccess", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return nil, err
	}
	return &box{path: string(path)}, nil
}
`},
	{name: "withsuccesshelper", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func temp() (string, error) {
	path, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return "", err
	}
	return string(path), nil
}
`},
	{name: "withsuccessinner", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func inner() (string, error) {
	path, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return "", err
	}
	return string(path), nil
}

func temp() (string, error) { return inner() }
`},
	{name: "withsuccesschecked", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	if err := os.Chdir("."); err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func temp() (string, error) {
	path, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return "", err
	}
	return string(path), nil
}
`},
	// The helper gives the value only together with an error.
	{name: "withfailure", rule: report.RuleSelfDeadlock, code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func temp() (string, error) {
	if err := os.Chdir("."); err != nil {
		return "no directory", err
	}
	return "", nil
}
`},
	{name: "withfailureinner", rule: report.RuleSelfDeadlock, code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func inner() (string, error) {
	path, err := os.Getwd()
	if err == nil {
		return "", nil
	}
	return path + "x", err
}

func temp() (string, error) { return inner() }
`},
	{name: "withfailurelater", rule: report.RuleSelfDeadlock, code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func inner() error { return os.Chdir(".") }

func temp() (string, error) {
	if err := inner(); err != nil {
		return "no directory", err
	}
	return "", nil
}
`},
	// Some bits of a number from outside.
	{name: "maskedbits", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func temp() (string, error) {
	number, _ := strconv.Atoi(os.Getenv("NUMBER"))
	if uint32(number)&0o700 != 0o700 {
		return "all", nil
	}
	return "", nil
}
`},
	{name: "maskedother", rule: report.RuleSelfDeadlock, code: `
type box struct {
	mu   sync.Mutex
	path string
}

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path != "" {
		println(b.name())
	}
	b.path = ""
}

func demo() {
	b, err := open()
	if err == nil {
		b.close()
		b.close()
	}
}

func open() (*box, error) {
	path, err := temp()
	if err != nil {
		return nil, err
	}
	return &box{path: path}, nil
}

func temp() (string, error) {
	info, err := os.Stat(".")
	if err != nil {
		return "", err
	}
	if uint32(info.Mode())&0o700 == 0o701 {
		return "all", nil
	}
	return "", nil
}
`},
}

// TestValueWithSuccess is TestPathsOccur for withSuccessCases.
func TestValueWithSuccess(t *testing.T) {
	t.Parallel()
	checkPaths(t, withSuccessCases)
}
