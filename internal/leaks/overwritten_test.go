package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestOverwrittenElement(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOverwrittenElement, `package p

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
)

type user struct {
	id   int
	name string
}

type chunk struct {
	data []byte
	n    int
}

func BadScan(rows *sql.Rows) (users []*user) {
	var u user
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		users = append(users, &u) // want "keeps a reference to the variable u and adds it to a slice, but the next iteration overwrites the same memory"
	}
	return users
}

func BadPointer(rows *sql.Rows) (users []*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		users = append(users, u) // want "the next iteration overwrites the same memory"
	}
	return users
}

func BadMap(dec *json.Decoder, names []string) map[string]*user {
	all := map[string]*user{}
	var u user
	for _, name := range names {
		dec.Decode(&u)
		all[name] = &u // want "stores it in a map"
	}
	return all
}

func BadAssign(names []string) (users []*user) {
	var u user
	for _, name := range names {
		u.name = name
		users = append(users, &u) // want "the variable u"
	}
	return users
}

func BadInterface(names []string) (users []any) {
	var u user
	for _, name := range names {
		u.name = name
		users = append(users, &u) // want "the variable u"
	}
	return users
}

func BadBuffer(r io.Reader) (chunks [][]byte) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return chunks
		}
		chunks = append(chunks, buf[:n]) // want "the list gets a slice that shares its memory"
	}
}

func BadChannel(r io.Reader, out chan<- []byte) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return
		}
		out <- buf[:n] // want "the receiver of out gets a slice"
	}
}

func BadStruct(r io.Reader, out chan<- chunk) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return
		}
		out <- chunk{buf[:n], n} // want "the receiver of out gets a slice"
	}
}

func BadScanner(r io.Reader) (lines [][]byte) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		lines = append(lines, s.Bytes()) // want "the list gets a slice"
	}
	return lines
}

func GoodInside(rows *sql.Rows) (users []*user) {
	for rows.Next() {
		var u user
		rows.Scan(&u.id, &u.name)
		users = append(users, &u)
	}
	return users
}

func GoodValue(rows *sql.Rows) (users []user) {
	var u user
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		users = append(users, u)
	}
	return users
}

func GoodNew(rows *sql.Rows) (users []*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		users = append(users, u)
		u = &user{}
	}
	return users
}

func GoodClone(r io.Reader) (chunks [][]byte) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return chunks
		}
		chunks = append(chunks, bytes.Clone(buf[:n]))
	}
}

func GoodBytes(r io.Reader) (all []byte) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return all
		}
		all = append(all, buf[:n]...)
	}
}

func GoodString(r io.Reader) (lines []string) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		lines = append(lines, string(s.Bytes()))
	}
	return lines
}

func GoodBreak(rows *sql.Rows) (users []*user) {
	var u user
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		if u.id > 0 {
			users = append(users, &u)
			break
		}
	}
	return users
}

func GoodShared(names []string) (counts []*int) {
	n := 0
	for range names {
		n++
		counts = append(counts, &n)
	}
	return counts
}

func GoodAnswer(r io.Reader, out chan<- []byte, done <-chan bool) {
	buf := make([]byte, 1024)
	for {
		n, err := r.Read(buf)
		if err != nil {
			return
		}
		out <- buf[:n]
		<-done
	}
}

func GoodScannerEach(readers []io.Reader) (lines [][]byte) {
	for _, r := range readers {
		s := bufio.NewScanner(r)
		if s.Scan() {
			lines = append(lines, s.Bytes())
		}
	}
	return lines
}

func parseHeader(b []byte) bool { return b[0] == '#' }

func GoodParse(flags []bool) (out [][]byte) {
	buf := make([]byte, 16)
	for _, f := range flags {
		if f && parseHeader(buf) {
			out = append(out, buf[:8])
		}
	}
	return out
}

type page struct {
	last  string
	links []link
}

type link struct {
	name string
	page *page
}

func GoodParent(names []string) *page {
	p := &page{}
	for _, name := range names {
		p.last = name
		p.links = append(p.links, link{name, p})
	}
	return p
}

type packet struct{ id string }

func GoodSameKey(rows *sql.Rows, p *packet, all map[string]*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id)
		all[p.id] = u
	}
}

func GoodFixedKey(rows *sql.Rows, all map[string]*user) {
	p := &packet{id: "fixed"}
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id)
		all[p.id] = u
	}
}

func BadScannedKey(rows *sql.Rows, p *packet, all map[string]*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&p.id, &u.name)
		all[p.id] = u // want "stores it in a map"
	}
}

func BadElementKey(rows *sql.Rows, keys []string, all map[string]*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id)
		keys[0] += "x"
		all[keys[0]] = u // want "stores it in a map"
	}
}

func BadOwnKey(rows *sql.Rows, all map[string]*user) {
	u := &user{}
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		all[u.name] = u // want "stores it in a map"
	}
}

func BadParts(rows *sql.Rows, parts []*packet, all map[string]*user) {
	u := &user{}
	for _, p := range parts {
		rows.Scan(&u.id)
		all[p.id] = u // want "stores it in a map"
	}
}

type network struct{ users []*user }

func GoodOwners(networks []*network) *user {
	u := &user{}
	for i, n := range networks {
		n.users = append(n.users, u)
		u.id = i
	}
	return u
}

func GoodTargets(rows *sql.Rows, n int) {
	var u user
	for rows.Next() {
		var targets []any
		targets = append(targets, &u.id)
		targets = append(targets, &u.name)
		rows.Scan(targets...)
		println(u.name)
	}
}

func GoodEach(rows *sql.Rows, use func([]*user)) {
	var u user
	var list []*user
	for rows.Next() {
		rows.Scan(&u.id, &u.name)
		list = append(list[:0], &u)
		use(list)
	}
}

type config struct{ name string }

func (c *config) ReadTimeout() int            { return 1 }
func (c *config) UnmarshalJSON(b []byte) error { return nil }
func (c *config) Scan(src any) error          { return nil }

func GoodReceiverMethod(ids []string, cfg config) []*config {
	var out []*config
	for range ids {
		_ = cfg.ReadTimeout()
		out = append(out, &cfg)
	}
	return out
}

func BadReceiverUnmarshal(blobs [][]byte) []*config {
	var cfg config
	var out []*config
	for _, b := range blobs {
		cfg.UnmarshalJSON(b)
		out = append(out, &cfg) // want "this code keeps a reference to the variable cfg"
	}
	return out
}

type rowReader struct{}

func (r *rowReader) Scan(dest ...any) error { return nil }

func GoodVariadicScanReceiver(ids []string, rr rowReader) []*rowReader {
	var out []*rowReader
	var dst int
	for range ids {
		rr.Scan(&dst)
		out = append(out, &rr)
	}
	return out
}

func BadReceiverScan(vals []any) []*config {
	var cfg config
	var out []*config
	for _, v := range vals {
		cfg.Scan(v)
		out = append(out, &cfg) // want "this code keeps a reference to the variable cfg"
	}
	return out
}
`)
}

// TestOverwrittenByOwnFunction checks that the code of a function of the module, and not its name, tells that it writes to its
// argument.
func TestOverwrittenByOwnFunction(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOverwrittenElement, `package p

import "encoding/json"

type item struct{ id int }

func decodeStore(it *item, id int) { it.id = id }

func decodeJSON(it *item, data []byte) error { return json.Unmarshal(data, it) }

func decodeBoth(data []byte, it *item) error { return decodeJSON(it, data) }

func BadStore() (out []*item) {
	var it item
	for i := range 3 {
		decodeStore(&it, i)
		out = append(out, &it) // want "the next iteration overwrites the same memory"
	}
	return out
}

func BadJSON(all [][]byte) (out []*item) {
	var it item
	for _, data := range all {
		decodeBoth(data, &it)
		out = append(out, &it) // want "the next iteration overwrites the same memory"
	}
	return out
}

func add(it *item, n int) { it.id += n }

func GoodSum(all []int) (out []*item) {
	var it item
	for _, n := range all {
		add(&it, n)
		out = append(out, &it)
	}
	return out
}

func decodeNothing(it *item) {}

func Guess() (out []*item) {
	var it item
	for range 3 {
		decodeNothing(&it)
		out = append(out, &it) // want "the next iteration overwrites the same memory"
	}
	return out
}
`)
}
