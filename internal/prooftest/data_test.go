package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// dataCases are about a text from outside of the program: read does not close its file if a function gives an error for the text.
var dataCases = []pathCase{
	dataCase("datafile", occurs, ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("dataopen", occurs, ``, `
in, err := os.Open(name)
if err != nil {
	return f.Close()
}
defer in.Close()
data, err := io.ReadAll(in)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datahelper", occurs, `
func parse(b []byte, to any) error { return json.Unmarshal(b, to) }
`, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := parse(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datatext", occurs, `
func duration(s string) error { _, err := time.ParseDuration(s); return err }
`, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := duration(strings.TrimSpace(string(data))); err != nil {
	return err
}
return f.Close()
`),
	dataCase("dataserver", occurs, `
var transport = &http.Transport{}
var client = &http.Client{Transport: transport}
`, `
server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "??") }))
defer server.Close()
resp, err := client.Get(server.URL)
if err != nil {
	return f.Close()
}
defer resp.Body.Close()
data, err := io.ReadAll(resp.Body)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("dataloop", occurs, ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
for range 2 {
	if err := json.Unmarshal(data, &x); err != nil {
		return err
	}
}
return f.Close()
`),
	dataCase("dataprintedlater", occurs, ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
fmt.Fprintln(io.Discard, string(data))
return f.Close()
`),
	// The call can also fail for a reason that is not the text.
	dataCase("dataaddress", occurs, `
var transport = &http.Transport{}
var client = &http.Client{Transport: transport}
`, `
resp, err := client.Get("http://127.0.0.1:1/")
if err != nil {
	return err
}
resp.Body.Close()
return f.Close()
`),
	// The program makes the text.
	dataCase("dataconstant", "", ``, `
data := []byte("{}")
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datamarshal", "", `
type custom struct{ err error }

func (c custom) MarshalJSON() ([]byte, error) { return []byte("{}"), c.err }

var from any = custom{}
`, `
data, err := json.Marshal(from)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datamemory", "", ``, `
data, err := io.ReadAll(strings.NewReader("{}"))
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datanothing", "", `
func isAddress(b []byte) error { _, err := url.Parse(string(b)); return err }
`, `
in, err := os.Open(name)
if err != nil {
	return f.Close()
}
defer in.Close()
data, err := io.ReadAll(io.LimitReader(in, 0))
if err != nil {
	return f.Close()
}
if err := isAddress(data); err != nil {
	return err
}
return f.Close()
`),
	dataCase("dataparameter", "", `
func parse(b []byte, to any) error { return json.Unmarshal(b, to) }
`, `
if err := parse([]byte("{}"), &x); err != nil {
	return err
}
return f.Close()
`),
	// The function changes the text.
	dataCase("datareplaced", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
data = []byte("{}")
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datacopied", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
copy(data, "{}")
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datastored", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
for i := range data {
	data[i] = '1'
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datarepaired", "", `
func repair(b []byte) { copy(b, "{}") }
`, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
repair(data)
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("dataliteral", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
func() { copy(data, "{}") }()
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datareplacedliteral", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
func() { data = []byte("{}") }()
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("databodyreplaced", "", `
func replace(r *http.Response) { r.Body = io.NopCloser(strings.NewReader("{}")) }
`, `
server := httptest.NewServer(http.NotFoundHandler())
defer server.Close()
resp, err := http.Get(server.URL)
if err != nil {
	return f.Close()
}
resp.Body.Close()
replace(resp)
data, err := io.ReadAll(resp.Body)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	// The function examined the text before.
	dataCase("datavalid", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if !json.Valid(data) {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datavalidhelper", "", `
func parse(b []byte, to any) error {
	if !json.Valid(b) {
		return nil
	}
	return json.Unmarshal(b, to)
}
`, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := parse(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datasecond", "", ``, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return f.Close()
}
if err := json.Unmarshal(data, &x); err != nil {
	return err
}
return f.Close()
`),
	dataCase("datasecondtext", "", `
func duration(s string) error { _, err := time.ParseDuration(s); return err }
`, `
data, err := os.ReadFile(name)
if err != nil {
	return f.Close()
}
if _, err := time.ParseDuration(string(data)); err != nil {
	return f.Close()
}
if err := duration(string(data)); err != nil {
	return err
}
return f.Close()
`),
}

// dataCase returns the case in which read runs the statements body while it has an open file. The file name has a text that no function
// can read.
func dataCase(name, shows, code, body string) pathCase {
	return pathCase{name: name, rule: report.RuleResourceLeak, shows: shows, code: code + `
func demo() {
	name := filepath.Join(os.TempDir(), fmt.Sprint("demo", os.Getpid()))
	os.WriteFile(name, []byte("??"), 0o600)
	defer os.Remove(name)
	read(name)
}

func read(name string) error {
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	var x any
	_ = x` + body + `}
`}
}
