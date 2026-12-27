package prooftest

import "github.com/ryanfowler/gotcha/internal/report"

// objectCases are servers with a reader and a writer. There is a race only if both have the same book, and if the program starts both.
var objectCases = []proofCase{
	{name: "objectone", rule: report.RuleProtectedData, shows: "race", code: books + `
func routes() []string {
	b := newBook()
	return serve(&reader{b}, &writer{b})
}
`},
	{name: "objectonefields", rule: report.RuleProtectedData, shows: "race", code: books + `
type shelf struct{ b *book }

func routes() []string {
	s := &shelf{newBook()}
	return serve(readerOf(s), writerOf(s))
}

func readerOf(s *shelf) *reader { return &reader{s.b} }
func writerOf(s *shelf) *writer { return &writer{s.b} }
`},
	// No command runs other.
	{name: "objectoneother", rule: report.RuleProtectedData, shows: "race", code: books + `
type shelf struct{ b *book }

func routes() []string {
	s := &shelf{newBook()}
	return serve(readerOf(s), writerOf(s))
}

func readerOf(s *shelf) *reader { return &reader{s.b} }
func writerOf(s *shelf) *writer { return &writer{s.b} }

func other() *book { return newBook() }
`},
	{name: "objecttwo", code: books + `
func routes() []string { return serve(&reader{newBook()}, &writer{newBook()}) }
`},
	{name: "objecttwocalls", code: books + `
func routes() []string { return serve(makeReader(), makeWriter()) }

func makeReader() *reader { return &reader{newBook()} }
func makeWriter() *writer { return &writer{newBook()} }
`},
	{name: "objectmap", code: books + `
var all = map[string]*book{"a": newBook(), "b": newBook()}

func routes() []string { return serve(&reader{all["a"]}, &writer{all["b"]}) }
`},
	{name: "objectmapfilled", code: books + `
var all = map[string]*book{}

func routes() []string {
	for _, name := range []string{"a", "b"} {
		all[name] = newBook()
	}
	return serve(&reader{all["a"]}, &writer{all["b"]})
}
`},
	{name: "objecteach", code: books + `
func routes() []string {
	http.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) { (&reader{newBook()}).ServeHTTP(w, r) })
	http.HandleFunc("/write", func(w http.ResponseWriter, r *http.Request) { (&writer{newBook()}).ServeHTTP(w, r) })
	return []string{"/read", "/write"}
}
`},
	{name: "objectloop", code: books + `
func routes() []string {
	paths := []string{"/read", "/write"}
	for i, path := range paths {
		b := newBook()
		if i == 0 {
			http.Handle(path, &reader{b})
		} else {
			http.Handle(path, &writer{b})
		}
	}
	return paths
}
`},
	{name: "objectreplaced", code: books + `
func routes() []string {
	b := newBook()
	rd := &reader{b}
	b = newBook()
	return serve(rd, &writer{b})
}
`},
	{name: "objectreplacedlater", code: books + `
type shelf struct{ b *book }

func routes() []string {
	s := &shelf{newBook()}
	rd := &reader{s.b}
	s.fill()
	return serve(rd, &writer{s.b})
}

func (s *shelf) fill() { s.b = newBook() }
`},

	{name: "sidesboth", rule: report.RuleProtectedData, shows: "race", code: books + `
func routes() []string {
	b := newBook()
	addReader(b)
	addWriter(b)
	return []string{"/read", "/write"}
}
` + adders},
	{name: "sidesone", code: books + `
var onlyRead = time.Now().Year() > 2000

func routes() []string {
	b := newBook()
	if onlyRead {
		addReader(b)
		return []string{"/read"}
	}
	addWriter(b)
	return []string{"/write"}
}
` + adders},
	{name: "sidesinside", code: books + `
var onlyRead = time.Now().Year() > 2000

func routes() []string {
	b := newBook()
	if onlyRead {
		http.Handle("/read", &reader{b})
		return []string{"/read"}
	}
	http.Handle("/write", &writer{b})
	return []string{"/write"}
}
`},
	{name: "sidesopposite", rule: report.RuleProtectedData, code: books + `
var onlyRead = time.Now().Year() > 2000

func routes() []string {
	b := newBook()
	var paths []string
	if onlyRead {
		addReader(b)
		paths = append(paths, "/read")
	}
	if !onlyRead {
		addWriter(b)
		paths = append(paths, "/write")
	}
	return paths
}
` + adders},
	{name: "sidesoppositeinside", rule: report.RuleProtectedData, code: books + `
var onlyRead = time.Now().Year() > 2000

func routes() []string {
	b := newBook()
	if onlyRead {
		http.Handle("/read", &reader{b})
	}
	return append(writes(b), "/read")
}

func writes(b *book) []string {
	if onlyRead {
		http.HandleFunc("/other", func(http.ResponseWriter, *http.Request) {})
		return []string{"/other"}
	}
	http.Handle("/write", &writer{b})
	return []string{"/write"}
}
`},
	{name: "sidessame", rule: report.RuleProtectedData, shows: "race", code: books + `
var isReady = time.Now().Year() > 2000

func routes() []string {
	b := newBook()
	if isReady {
		addReader(b)
	}
	if isReady {
		addWriter(b)
	}
	return []string{"/read", "/write"}
}
` + adders},
	{name: "sidesloop", rule: report.RuleProtectedData, shows: "race", code: books + `
func routes() []string {
	b := newBook()
	paths := []string{"/read", "/write"}
	for _, path := range paths {
		if path == "/read" {
			addReader(b)
		} else {
			addWriter(b)
		}
	}
	return paths
}
` + adders},
}

// books has a reader that does not lock the book, and a writer that does.
const books = `
type book struct {
	mu    sync.Mutex
	pages int
}

func newBook() *book { return &book{} }

func (b *book) add() { b.mu.Lock(); defer b.mu.Unlock(); b.pages++ }
func (b *book) size() int { b.mu.Lock(); defer b.mu.Unlock(); return b.pages }
func (b *book) guess() int { return b.pages }

type reader struct{ b *book }

func (rd *reader) ServeHTTP(w http.ResponseWriter, r *http.Request) { _ = rd.b.guess() }

type writer struct{ b *book }

func (wr *writer) ServeHTTP(w http.ResponseWriter, r *http.Request) { wr.b.add(); _ = wr.b.size() }

func serve(rd *reader, wr *writer) []string {
	http.Handle("/read", rd)
	http.Handle("/write", wr)
	return []string{"/read", "/write"}
}
`

const adders = `
func addReader(b *book) { http.Handle("/read", &reader{b}) }
func addWriter(b *book) { http.Handle("/write", &writer{b}) }
`
