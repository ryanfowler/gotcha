package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// dependCases have a condition whose value depends on a different value that the way needs: the status and the body of one response, the error
// and the count of one call, the length of a list before a loop and in it, or a field that a function value changes. For each case that shows
// something, there are cases of the same form without a defect.
var dependCases = []pathCase{
	{name: "dependsh1", rule: report.RuleHTTPBodyLeak, code: `
func hasNoBodyStatus(code int) bool { return code == 204 || code == 304 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if hasNoBodyStatus(resp.StatusCode) {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh2", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode-200 == 4 || resp.StatusCode-300 == 4 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh3", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	for _, c := range []int{204, 304} {
		if resp.StatusCode == c {
			return nil
		}
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh4", rule: report.RuleHTTPBodyLeak, code: `
type State struct{ mode int }

func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	s := State{mode: resp.StatusCode}
	if s.mode == 204 || s.mode == 304 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh5", code: `
func hasNoBody(resp *http.Response) bool { return resp.StatusCode == 204 || resp.StatusCode == 304 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if hasNoBody(resp) {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh6", rule: report.RuleHTTPBodyLeak, code: `
var noBody = map[int]bool{204: true, 304: true}

func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if noBody[resp.StatusCode] {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh7", code: `
func examine(resp *http.Response) error {
	if resp.StatusCode == 204 {
		return errors.New("bad")
	}
	return nil
}
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if examine(resp) != nil {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh8", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if strings.HasPrefix(resp.Status, "204") {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh9", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	code := int64(resp.StatusCode)
	if code == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh10", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if fmt.Sprint(resp.StatusCode) == "204" {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh11", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.ContentLength == 0 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh12", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	code := resp.StatusCode + 0
	if code == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsh13", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode&0xff == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsu1", rule: report.RuleHTTPBodyLeak, shows: "file", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 500 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode != 200 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsu2", rule: report.RuleHTTPBodyLeak, shows: "file", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 500 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode/100 != 2 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsu3", rule: report.RuleHTTPBodyLeak, shows: "file", code: `
func isBad(code int) bool { return code >= 400 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 500 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if isBad(resp.StatusCode) {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsr1", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadFull(r, buf)
	if rerr == nil && n < 8 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr2", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadAtLeast(r, buf, 8)
	if rerr == nil && n < 8 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr3", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := r.Read(buf)
	if rerr == nil && n > 8 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr4", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := r.Read(buf)
	if n < 0 && rerr == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr5", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	m, rerr := io.CopyN(io.Discard, r, 8)
	if rerr == nil && m != 8 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr6", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h, rerr := os.Open(".")
	if rerr == nil && h == nil {
		return nil
	}
	if h != nil {
		h.Close()
	}
	return f.Close()
}
`},
	{name: "dependsr7", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	n, rerr := f.WriteString("abc")
	if rerr == nil && n != 3 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr8", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadFull(r, buf)
	if rerr == nil {
		if n != len(buf) {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "dependsr9", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	v, rerr := strconv.Atoi(os.Getenv("X"))
	if rerr != nil {
		v = 7
	}
	if v > 5 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr10", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	st, rerr := os.Stat(".")
	if rerr == nil && st.IsDir() {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr12", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadFull(r, buf)
	if n < 8 && rerr == nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsr13", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadFull(r, buf)
	if n == 8 && rerr != nil {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsi1", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	if len(s.items) > 0 {
		return nil
	}
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi2", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	if len(s.byname) > 0 {
		return nil
	}
	for _, it := range s.byname {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi3", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(os.Args) }
func read(items []string) error {
	if len(items) > 0 {
		return nil
	}
	for _, it := range items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi4", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func emptySlice() []string { return nil }

func demo() { read() }
func read() error {
	for _, it := range emptySlice() {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi5", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	if len(s.items) == 0 {
		return nil
	}
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi6", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi7", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	if len(s.items) != 0 {
		return nil
	}
	for i := 0; i < len(s.items); i++ {
		it := s.items[i]
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi8", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	if s.items != nil {
		return nil
	}
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi9", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(os.Args) }
func read(items []string) error {
	if len(items) > 100 {
		return nil
	}
	for _, it := range items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi10", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func zero() int { return 0 }

func demo() { read() }
func read() error {
	for range zero() {
		it := "a"
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi11", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(len(os.Args)) }
func read(n int) error {
	if n > 0 {
		return nil
	}
	for range n {
		it := "a"
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi12", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(len(os.Args)) }
func read(n int) error {
	if n > 0 {
		return nil
	}
	for i := 0; i < n; i++ {
		it := "a"
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi13", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read(gset) }
func read(s *set) error {
	empty := len(s.items) == 0
	if !empty {
		return nil
	}
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi14", rule: report.RuleResourceLeak, code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func (s *set) has() bool { return len(s.items) > 0 }

func demo() { read(gset) }
func read(s *set) error {
	if s.has() {
		return nil
	}
	for _, it := range s.items {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsg1", rule: report.RuleHTTPBodyLeak, code: `
func isSmall(code int) bool { return code <= 204 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if !isSmall(resp.StatusCode) {
		return resp.Body.Close()
	}
	if resp.StatusCode > 203 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg2", code: `
func isSmall(r *http.Response) bool { return r.StatusCode <= 204 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	if !isSmall(resp) {
		return resp.Body.Close()
	}
	if resp.StatusCode > 203 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg3", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	r := *resp
	if r.StatusCode == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg4", rule: report.RuleHTTPBodyLeak, code: `
func check(code int) error {
	if code == 204 {
		return errors.New("empty")
	}
	return nil
}
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if check(resp.StatusCode) != nil {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg5", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.Request.Method == "HEAD" {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg6", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.Header.Get("Content-Length") == "0" {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg7", rule: report.RuleHTTPBodyLeak, code: `
var gcode int

func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	gcode = resp.StatusCode
	if gcode == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg8", rule: report.RuleHTTPBodyLeak, code: `
type client struct{ last int }

var c client

func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	c.last = resp.StatusCode
	if c.last == 204 {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg9", rule: report.RuleHTTPBodyLeak, code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if http.StatusText(resp.StatusCode) == "No Content" {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg10", code: `
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	empty := false
	switch resp.StatusCode {
	case 204, 304:
		empty = true
	}
	if empty {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg12", rule: report.RuleHTTPBodyLeak, code: `
var want = 204

func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode == want {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsg13", rule: report.RuleHTTPBodyLeak, code: `
func expected() int { return 204 }
func demo() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Read(make([]byte, 512))
		fmt.Fprint(c, "HTTP/1.1 204 X\r\n\r\n")
	}()
	read("http://" + listener.Addr().String())
}

func read(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}

	if resp.StatusCode == expected() {
		return errors.New("status")
	}
	return resp.Body.Close()
}
`},
	{name: "dependsk1", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	rd := bufio.NewReader(r)
	s, rerr := rd.ReadString(10)
	if rerr != nil {
		return f.Close()
	}
	if len(s) == 0 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk2", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	rd := bufio.NewReader(r)
	s, rerr := rd.ReadString(10)
	if rerr == nil && s == "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk3", rule: report.RuleResourceLeak, code: `
type box struct{ name string }

func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	rd := bufio.NewReader(r)
	s, rerr := rd.ReadString(10)
	if rerr != nil {
		return f.Close()
	}
	b := box{name: s}
	if b.name == "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk4", rule: report.RuleResourceLeak, code: `
type box struct{ n int }

func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	buf := make([]byte, 8)
	n, rerr := io.ReadFull(r, buf)
	if rerr != nil {
		return f.Close()
	}
	b := box{n: n}
	if b.n < 8 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk5", code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	b := byte(len(os.Args))
	if b+1 > 255 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk7", rule: report.RuleResourceLeak, code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	v, _ := strconv.ParseUint(os.Getenv("N"), 10, 8)
	if v > 300 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsi15", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func fixed() []string { return []string{} }

func demo() { read() }
func read() error {
	for _, it := range fixed() {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi16", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	m := map[string]string{}
	for _, it := range m {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi17", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	var l []string
	for _, it := range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi18", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	l := make([]string, 0, 4)
	for _, it := range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi19", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	for _, it := range []string{"a", "b"} {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi20", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	for i := range 3 {
		it := os.Args[0]
		_ = i
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi21", rule: report.RuleResourceLeak, shows: "file", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	for i := 0; i < 3; i++ {
		it := os.Args[0]
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsi22", code: `
type set struct {
	items  []string
	byname map[string]string
	ready  bool
}

var gset = &set{items: os.Args, byname: map[string]string{"a": "b"}}

func demo() { read() }
func read() error {
	for i := 3; i < 3; i++ {
		it := os.Args[0]
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return errors.New(it)
	}
	return nil
}
`},
	{name: "dependsw0", rule: report.RuleResourceLeak, shows: "file", code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}

	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw1", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	clear(w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw2", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	w.h.fn(w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw3", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	w.hooks[0](w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw4", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for _, h := range w.hooks {
		h(w)
	}
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw5", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	func() { w.h.fn(w) }()
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw6", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	fs := map[string]func(*Worker){"a": clear}
	fs["a"](w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsk8", code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	b := os.Args[0][0]
	if b+1 > 255 {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsk9", code: `
func demo() { read(bytes.NewReader(make([]byte, 20))) }
func read(r io.Reader) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	i := int8(127)
	ok := false
	for i < i+1 {
		ok = true
		break
	}
	if ok {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb1", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable()         { c.skip = true }
func (c *Cfg) Enabler() func() { return c.enable }
func demo()                    { c := &Cfg{}; c.Enabler()(); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb2", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable()    { c.skip = true }
func Enabler() func(*Cfg) { return (*Cfg).enable }
func demo()               { c := &Cfg{}; Enabler()(c); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb3", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable()               { c.skip = true }
func (c *Cfg) Start(once *sync.Once) { once.Do(c.enable) }
func demo()                          { c := &Cfg{}; c.Start(new(sync.Once)); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb4", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable() { c.skip = true }

type run struct{ f func() }

func (c *Cfg) Runs() *run { return &run{f: c.enable} }
func (r *run) Do()        { r.f() }
func demo()               { c := &Cfg{}; c.Runs().Do(); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb5", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable() { c.skip = true }
func (c *Cfg) Start()  { c.enable() }
func demo()            { c := &Cfg{}; c.Start(); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb6", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable() { c.skip = true }

func demo() { c := &Cfg{}; _ = c; c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb7", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable() { c.skip = true }

type enabler interface{ enable() }

func demo() { c := &Cfg{}; var e enabler = c; e.enable(); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsb8", rule: report.RuleResourceLeak, shows: "file", code: `
type Cfg struct{ skip bool }

func (c *Cfg) enable() { c.skip = true }

type outer struct{ *Cfg }

func (c *Cfg) Run()            { c.enable() }
func run(r interface{ Run() }) { r.Run() }
func demo()                    { c := &Cfg{}; run(outer{c}); c.Read() }
func (c *Cfg) Read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsw7", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := w.clear
	h()
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw8", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	h := (*Worker).clear
	h(w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw9", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	run(w.clear)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw10", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	w.all()
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw11", rule: report.RuleResourceLeak, code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	w.reset()
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsw12", rule: report.RuleResourceLeak, shows: "file", code: `
type hook struct{ fn func(*Worker) }
type Worker struct {
	ready bool
	hooks []func(*Worker)
	h     hook
}

func clear(w *Worker)    { w.ready = false }
func (w *Worker) SetUp() { w.ready = true; w.h.fn = clear; w.hooks = append(w.hooks, clear) }

func demo()                { w := &Worker{}; w.SetUp(); Read(w) }
func Read(w *Worker) error { return read(w) }
func read(w *Worker) error {
	if !w.ready {
		return nil
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	other(w)
	if w.ready {
		return errors.New("ready")
	}
	return f.Close()
}
func (w *Worker) clear() { w.ready = false }
func run(f func())       { f() }
func (w *Worker) all() {
	for _, h := range w.hooks {
		h(w)
	}
}
func (w *Worker) reset()  { w.h.fn(w) }
func other(w *Worker) int { return len(w.hooks) }
`},
	{name: "dependsi24", rule: report.RuleResourceLeak, code: `
type flags struct{ on bool }

func demo() { read(nil) }
func read(names []string) error {
	fl := flags{}
	for _, name := range names {
		fl.on = fl.on && name != ""
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if fl.on {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj1", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

func load(v validator) error {
	if err := json.Unmarshal([]byte("{}"), v); err != nil {
		return err
	}
	return v.Validate()
}
func demo() { c := &conf{}; load(c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj2", rule: report.RuleResourceLeak, shows: "file", code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

func load(v any) error { return json.Unmarshal([]byte("{\"Skip\":true}"), v) }
func demo()            { c := &conf{}; load(c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj3", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

var decode = func(v any) error { return json.Unmarshal([]byte("{}"), v) }

func demo() { c := &conf{}; decode(c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj4", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }
type dec struct{ f func([]byte, any) error }

var d = dec{json.Unmarshal}

func demo() { c := &conf{}; d.f([]byte("{}"), c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj5", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }
type into interface{ Into(v validator) error }

type own struct{}

func (own) Into(v validator) error { return v.Validate() }

var Ext into = own{}

func demo() { c := &conf{}; Ext.Into(c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj6", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

func load(v validator) error { return v.Validate() }
func demo()                  { c := &conf{}; load(c); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj7", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }
type box[T any] struct{ v T }

func (b *box[T]) load() error { return json.Unmarshal([]byte("{}"), &b.v) }
func of(b *box[conf])         { b.v.read() }
func demo()                   { c := &conf{}; (&box[conf]{}).load(); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj12", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

func load(v validator) error { return json.Unmarshal([]byte("{}"), v) }
func of() validator          { return &conf{} }
func demo()                  { c := &conf{}; load(of()); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsj13", rule: report.RuleResourceLeak, code: `
type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

type validator interface{ Validate() error }

func demo() { c := &conf{}; c.Validate(); c.read() }
func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskassert", code: `
func demo()            { Read(1) }
func Read(x any) error { return read(x) }
func read(x any) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := x.(string); !ok && s != "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskassertlen", code: `
func demo()            { Read(1) }
func Read(x any) error { return read(x) }
func read(x any) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := x.(string); !ok {
		if len(s) > 0 {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "dependskassertvalue", rule: report.RuleResourceLeak, code: `
func demo()            { Read(1) }
func Read(x any) error { return read(x) }
func read(x any) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := x.(string); s != "" {
		if !ok {
			return nil
		}
	}
	return f.Close()
}
`},
	{name: "dependsklookup", code: `
func demo()                          { Read(nil) }
func Read(m map[string]string) error { return read(m) }
func read(m map[string]string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := m["a"]; !ok && s != "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsklookuptwice", rule: report.RuleResourceLeak, code: `
func demo()                          { Read(nil) }
func Read(m map[string]string) error { return read(m) }
func read(m map[string]string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if _, ok := m["a"]; !ok && m["a"] != "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskassertyes", rule: report.RuleResourceLeak, shows: "file", code: `
func demo()            { var x any; json.Unmarshal([]byte("\"a\""), &x); Read(x) }
func Read(x any) error { return read(x) }
func read(x any) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := x.(string); ok && s != "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsklookupyes", rule: report.RuleResourceLeak, shows: "file", code: `
func demo()                          { var m map[string]string; json.Unmarshal([]byte("{\"a\":\"b\"}"), &m); Read(m) }
func Read(m map[string]string) error { return read(m) }
func read(m map[string]string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := m["a"]; ok && s != "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsklookupzero", rule: report.RuleResourceLeak, shows: "file", code: `
func demo()                          { var m map[string]string; json.Unmarshal([]byte("{}"), &m); Read(m) }
func Read(m map[string]string) error { return read(m) }
func read(m map[string]string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if s, ok := m["a"]; !ok && s == "" {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskemptycut", code: `
func none(list []string) []string { return list[:0] }
func demo()                       { Read(os.Args) }
func Read(list []string) error    { return read(list) }
func read(list []string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range none(list) {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskfilledmap", rule: report.RuleResourceLeak, code: `
func demo()                    { Read(nil) }
func Read(list []string) error { return read(list) }
func none() map[string]int     { return map[string]int{} }
func read(list []string) error {
	entries := none()
	for _, name := range list {
		entries[name] = 1
	}
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range entries {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependskemptymap", code: `
func none() map[string]int     { return map[string]int{} }
func demo()                    { Read(nil) }
func Read(list []string) error { return read(list) }
func read(list []string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	for range none() {
		return nil
	}
	return f.Close()
}
`},
	{name: "dependsguardmap", rule: report.RuleResourceLeak, code: `
func demo() { GuardMap(nil) }
func GuardMap(m map[string]string) {
	if len(m) > 0 {
		return
	}
	for k := range m {
		f, err := os.Open(k)
		if err != nil {
			return
		}
		_ = f
	}
}
`},
	{name: "dependsguardnil", rule: report.RuleResourceLeak, code: `
func demo() { GuardNil(nil) }
func GuardNil(items []string) {
	if items != nil {
		return
	}
	for _, it := range items {
		f, err := os.Open(it)
		if err != nil {
			return
		}
		_ = f
	}
}
`},
}

// outerPackage calls a method of a value that a different package possibly changes before.
const outerPackage = `package outer

import "encoding/json"

type Message interface{ Validate() error }

func Load(m Message) error { return json.Unmarshal([]byte("{}"), m) }
`

// TestChangedOutside checks that a leak has no proof if only a different package can set the field that it needs.
func TestChangedOutside(t *testing.T) {
	t.Parallel()
	calls := map[string]string{
		"call": `func start(c *conf) { outer.Load(c); c.read() }`,
		"field": `type loader struct{ load func(outer.Message) error }

var json = loader{outer.Load}

func start(c *conf) { json.load(c); c.read() }`,
		"helper": `func set(c *conf) error { return outer.Load(c) }

func start(c *conf) { set(c); c.read() }`,
		"list": `var all []outer.Message

func add(c *conf) { all = append(all, c) }

func start(c *conf) {
	add(c)
	for _, m := range all {
		outer.Load(m)
	}
	c.read()
}`,
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n", "outer/outer.go": outerPackage}
	for name, code := range calls {
		files[name+"/case.go"] = `package demo

import (
	"os"

	"example.com/demo/outer"
)

type conf struct{ Skip bool }

func (c *conf) Validate() error { return nil }

func Demo() { start(&conf{}) }

func (c *conf) read() error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	if c.Skip {
		return nil
	}
	return f.Close()
}

` + code + "\n"
	}
	findings := clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=leaks", "./...").Findings
	for _, f := range findings {
		if f.Rule != report.RuleResourceLeak || f.Confidence == report.ConfidenceProven {
			t.Errorf("want a leak without a proof, got %+v", f)
		}
	}
	if len(findings) != len(calls) {
		t.Errorf("got %d findings, want %d", len(findings), len(calls))
	}
}
