package engine

import (
	"go/types"
	"iter"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Memory tells which memory of an argument a function of the standard library uses.
type Memory uint8

const (
	// Object is the object that the argument is or points to, or a field of it.
	Object Memory = iota
	// MapEntries is the contents of a map.
	MapEntries
	// Elements is all the elements of a slice. The argument can point to the slice.
	Elements
	// FirstElements is some elements of a slice, from its start.
	FirstElements
	// SpareElements is the elements of a slice, but only if its array has space for the
	// result. If not, the function makes a new array and does not change the slice, as
	// append does. An analysis that needs a sure change must ignore such a write.
	SpareElements
	// ElementOrder is the order of the elements of a list. Its length, for example, is
	// other memory.
	ElementOrder
	// Delegate is an object that the argument holds as an interface, such as the source of
	// a random generator. The object can have its own lock.
	Delegate
)

// StdlibUse is a use of memory by a call of the standard library.
type StdlibUse struct {
	// Value is the argument that leads to the memory. If the function gets it as an
	// interface, Value is the value in the interface, if the code shows it.
	Value  ssa.Value
	Memory Memory
	Field  string // the field of an Object, or "" if it is not known
	Write  bool
}

// StdlibUses returns the memory that a call of the standard library uses, in the order of
// the arguments. A model gives the uses, so the result is empty for a function without one,
// and it does not hold the uses that depend on the source only. All analyses use this one
// model. An analysis that does not follow some kind of memory ignores the uses of that kind.
func StdlibUses(call *ssa.CallCommon) iter.Seq[StdlibUse] {
	return func(yield func(StdlibUse) bool) {
		for _, e := range stdlibEffects(call) {
			v := e.value(call)
			if v == nil || e.only != nil && !e.only(v.Type()) {
				continue
			}
			if !yield(StdlibUse{Value: v, Memory: e.memory, Field: e.field, Write: e.write}) {
				return
			}
		}
	}
}

// effect is a use of memory by each call of a function. The receiver of a method is
// argument 0.
type effect struct {
	arg    int
	memory Memory
	field  string
	write  bool
	only   func(types.Type) bool // the types of the argument with this effect; nil for all
}

// value returns the argument of call that has the effect, or nil.
func (e *effect) value(call *ssa.CallCommon) ssa.Value {
	i := e.arg
	if call.IsInvoke() {
		if i == 0 {
			return call.Value
		}
		i--
	}
	if i >= len(call.Args) {
		return nil
	}
	if in, ok := call.Args[i].(*ssa.MakeInterface); ok {
		return in.X
	}
	return call.Args[i]
}

// stdlibFunc names a function of a package. recv is "" if it is not a method.
type stdlibFunc struct{ recv, name string }

func stdlibEffects(call *ssa.CallCommon) []effect {
	fn := call.Method
	if fn == nil {
		callee := call.StaticCallee()
		// The receiver of a bound method is not an argument.
		if callee == nil || strings.HasPrefix(callee.Synthetic, "bound method") {
			return nil
		}
		fn, _ = callee.Object().(*types.Func)
	}
	if fn == nil || fn.Pkg() == nil {
		return nil
	}
	funcs := stdlibModel[fn.Pkg().Path()]
	if funcs == nil {
		return nil
	}
	return funcs[stdlibFunc{RecvName(fn), fn.Name()}]
}

func reads(arg int, memory Memory) effect  { return effect{arg: arg, memory: memory} }
func writes(arg int, memory Memory) effect { return effect{arg: arg, memory: memory, write: true} }

// ofField returns the effect e for one field of its object.
func (e effect) ofField(name string) effect {
	e.field = name
	return e
}

// ofSlice returns the effect e for an argument that is a slice or points to one. Other
// types with the methods of heap.Interface can have their own lock.
func (e effect) ofSlice() effect {
	e.only = func(t types.Type) bool {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		_, ok := t.Underlying().(*types.Slice)
		return ok
	}
	return e
}

// numbers returns the effects of a method of package math/big: a use of the receiver, and
// a use of each argument that is a number. written holds the arguments that get a result.
func numbers(written ...int) []effect {
	var out []effect
	for arg := range 5 { // no method has more arguments
		e := effect{arg: arg, write: slices.Contains(written, arg)}
		if arg > 0 {
			e.only = isBigNumber
		}
		out = append(out, e)
	}
	return out
}

func isBigNumber(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	elem := types.Unalias(ptr.Elem())
	return TypeIs(elem, "math/big.Int") || TypeIs(elem, "math/big.Float") || TypeIs(elem, "math/big.Rat")
}

// stdlibModel holds the effects of the functions of each package. The analysis of
// races derives most effects from the source of a library. Do not add a function here if
// its source shows the effect on each path, unless package lockset needs it.
var stdlibModel = func() map[string]map[stdlibFunc][]effect {
	model := make(map[string]map[stdlibFunc][]effect)
	// add sets the effects of functions of a package. recv is the name of the type of
	// their receiver, or "". names holds their names, with spaces between them.
	add := func(pkg, recv, names string, effects ...effect) {
		if model[pkg] == nil {
			model[pkg] = make(map[stdlibFunc][]effect)
		}
		for name := range strings.FieldsSeq(names) {
			fn := stdlibFunc{recv, name}
			if _, ok := model[pkg][fn]; ok {
				panic("two models of " + pkg + "." + recv + "." + name)
			}
			model[pkg][fn] = effects
		}
	}
	readsRecv, writesRecv := reads(0, Object), writes(0, Object)

	add("maps", "", "Clone Keys Values", reads(0, MapEntries))
	add("maps", "", "Equal EqualFunc", reads(0, MapEntries), reads(1, MapEntries))
	add("maps", "", "Copy", writes(0, MapEntries), reads(1, MapEntries))
	add("maps", "", "DeleteFunc Insert", writes(0, MapEntries))

	add("slices", "", "Sort SortFunc SortStableFunc Reverse Delete DeleteFunc Compact CompactFunc", writes(0, Elements))
	add("slices", "", "Insert Replace", writes(0, SpareElements))
	add("slices", "", `Clone Contains ContainsFunc Index IndexFunc IsSorted IsSortedFunc Min MinFunc Max MaxFunc
		BinarySearch BinarySearchFunc All Values Backward Chunk`, reads(0, Elements))
	add("slices", "", "Equal EqualFunc Compare CompareFunc", reads(0, Elements), reads(1, Elements))

	add("sort", "", "Ints Float64s Strings Slice SliceStable", writes(0, Elements))
	add("sort", "", "IntsAreSorted Float64sAreSorted StringsAreSorted SliceIsSorted", reads(0, Elements))

	add("bytes", "Buffer", `Write WriteByte WriteRune WriteString WriteTo Read ReadByte ReadBytes ReadFrom ReadRune
		ReadString Reset Truncate Grow Next UnreadByte UnreadRune`, writesRecv)
	add("bytes", "Buffer", "Bytes String Len Cap Available AvailableBuffer", readsRecv)
	add("bytes", "", `Clone ContainsAny ContainsFunc ContainsRune Fields FieldsFunc IndexAny IndexByte IndexFunc
		IndexRune LastIndexAny LastIndexByte LastIndexFunc Repeat Runes Title ToLower ToTitle ToUpper ToValidUTF8
		Trim TrimFunc TrimLeft TrimLeftFunc TrimRight TrimRightFunc TrimSpace`, reads(0, Elements))
	add("bytes", "", "Map ToLowerSpecial ToTitleSpecial ToUpperSpecial", reads(1, Elements))
	add("bytes", "", `Compare Contains Count Cut CutPrefix CutSuffix Equal EqualFold HasPrefix HasSuffix Index LastIndex
		Split SplitAfter SplitAfterN SplitN TrimPrefix TrimSuffix`, reads(0, Elements), reads(1, Elements))
	add("bytes", "", "Replace ReplaceAll", reads(0, Elements), reads(1, Elements), reads(2, Elements))

	add("strings", "Builder", "Write WriteByte WriteRune WriteString Reset Grow", writesRecv)
	add("strings", "Builder", "String Len Cap", readsRecv)

	for _, pkg := range []string{"bytes", "strings"} {
		add(pkg, "Reader", "Read ReadByte ReadRune Reset Seek UnreadByte UnreadRune WriteTo", writesRecv)
		add(pkg, "Reader", "Len", readsRecv)
	}

	add("bufio", "Reader", `Read ReadByte ReadBytes ReadLine ReadRune ReadSlice ReadString Discard Peek Reset UnreadByte
		UnreadRune WriteTo`, writesRecv)
	add("bufio", "Reader", "Buffered Size", readsRecv)
	add("bufio", "Writer", "Write WriteByte WriteRune WriteString Flush Reset ReadFrom", writesRecv)
	add("bufio", "Writer", "Available AvailableBuffer Buffered Size", readsRecv)
	add("bufio", "Scanner", "Scan Buffer Split", writesRecv)
	add("bufio", "Scanner", "Bytes Text Err", readsRecv)

	// Read and Seed change the generator itself. The other methods change only its source.
	for _, pkg := range []string{"math/rand", "math/rand/v2"} {
		add(pkg, "Rand", `Int Intn IntN Int31 Int31n Int32 Int32N Int63 Int63n Int64 Int64N Uint UintN Uint32 Uint32N
			Uint64 Uint64N Float32 Float64 ExpFloat64 NormFloat64 Perm Shuffle`, writes(0, Delegate))
	}
	add("math/rand", "Rand", "Read Seed", writesRecv)

	for _, recv := range []string{"Int", "Float", "Rat"} {
		add("math/big", recv, `Set SetInt64 SetUint64 SetString SetBytes SetBits SetFloat64 SetFrac SetFrac64 SetInt
			SetRat SetMode SetPrec Add Sub Mul Div Quo Rem Mod Exp Abs Neg Not And AndNot Or Xor Lsh Rsh Sqrt Inv
			ModInverse ModSqrt Binomial MulRange Rand SetBit UnmarshalText UnmarshalJSON GobDecode Scan`, numbers(0)...)
		add("math/big", recv, "QuoRem DivMod", numbers(0, 3)...)
		add("math/big", recv, "GCD", numbers(0, 1, 2)...)
		add("math/big", recv, `Cmp CmpAbs Sign BitLen Bits Bit Bytes Int64 Uint64 Float64 Float32 IsInt IsInt64 IsUint64
			IsInf Num Denom String Text Format MarshalText MarshalJSON GobEncode ProbablyPrime Prec MinPrec Mode Acc`, numbers()...)
		add("math/big", recv, "FillBytes", readsRecv, writes(1, Elements))
	}

	add("container/list", "List", "Init PushBack PushBackList PushFront PushFrontList Remove InsertAfter InsertBefore", writesRecv)
	add("container/list", "List", "MoveAfter MoveBefore MoveToBack MoveToFront", writes(0, ElementOrder))
	add("container/list", "List", "Front Back Len", readsRecv)
	add("container/heap", "", "Init Fix", writes(0, Elements).ofSlice())
	add("container/heap", "", "Push Pop Remove", writes(0, Object).ofSlice(), writes(0, Elements).ofSlice())
	add("container/ring", "Ring", "Link Unlink", writesRecv.ofField("next"))
	add("container/ring", "Ring", "Next Prev Move Len", readsRecv.ofField("next"))

	add("net/http", "Header", "Set Add Del", writes(0, MapEntries))
	add("net/http", "Header", "Get Values Clone Write WriteSubset", reads(0, MapEntries))
	add("net/url", "Values", "Set Add Del", writes(0, MapEntries))
	add("net/url", "Values", "Get Has Encode", reads(0, MapEntries))

	for _, recv := range []string{"ByteOrder", "bigEndian", "littleEndian", "nativeEndian"} {
		add("encoding/binary", recv, "PutUint16 PutUint32 PutUint64", writes(1, FirstElements))
		add("encoding/binary", recv, "Uint16 Uint32 Uint64", reads(1, FirstElements))
	}
	add("encoding/binary", "", "PutVarint PutUvarint", writes(0, FirstElements))
	add("encoding/binary", "", "Varint Uvarint", reads(0, FirstElements))
	add("encoding/hex", "", "Encode Decode", writes(0, FirstElements), reads(1, FirstElements))
	add("encoding/hex", "", "EncodeToString", reads(0, Elements))
	for _, pkg := range []string{"encoding/base64", "encoding/base32"} {
		add(pkg, "Encoding", "Encode Decode", writes(1, FirstElements), reads(2, FirstElements))
		add(pkg, "Encoding", "EncodeToString", reads(1, Elements))
	}
	add("encoding/json", "Encoder", "SetEscapeHTML SetIndent", writesRecv)
	add("encoding/json", "Encoder", "Encode", readsRecv)
	add("encoding/json", "Decoder", "Decode DisallowUnknownFields UseNumber More Token", writesRecv)
	add("encoding/csv", "Reader", "Read ReadAll", writesRecv)
	add("encoding/csv", "Reader", "FieldPos InputOffset", readsRecv)
	add("encoding/csv", "Writer", "Write WriteAll", writesRecv, reads(1, Elements))
	add("encoding/csv", "Writer", "Flush", writesRecv)
	add("encoding/csv", "Writer", "Error", readsRecv)
	add("encoding/xml", "Decoder", "Decode DecodeElement Token RawToken Skip", writesRecv)
	add("encoding/xml", "Decoder", "InputOffset InputPos", readsRecv)
	add("encoding/xml", "Encoder", "Encode EncodeElement EncodeToken Flush Close Indent", writesRecv)

	add("text/tabwriter", "Writer", "Write", writesRecv, reads(1, FirstElements))
	add("text/tabwriter", "Writer", "Init Flush", writesRecv)
	add("text/scanner", "Scanner", "Init Scan Next", writesRecv)
	// Peek and TokenText can change the scanner, but only in the first call after Init.
	add("text/scanner", "Scanner", "Peek TokenText Pos", readsRecv)

	add("mime/multipart", "Reader", "NextPart NextRawPart ReadForm", writesRecv)
	add("mime/multipart", "Writer", "CreatePart CreateFormFile CreateFormField WriteField Close", writesRecv.ofField("lastpart"))
	add("mime/multipart", "Writer", "SetBoundary", writesRecv.ofField("boundary"))
	add("archive/tar", "Reader", "Next", writesRecv)
	add("archive/tar", "Reader", "Read", writesRecv, writes(1, FirstElements))
	add("archive/tar", "Writer", "WriteHeader Flush Close AddFS", writesRecv)
	add("archive/tar", "Writer", "Write", writesRecv, reads(1, FirstElements))
	add("archive/zip", "Writer", "Create CreateHeader CreateRaw Copy SetOffset SetComment Flush Close AddFS RegisterCompressor", writesRecv)
	for _, pkg := range []string{"compress/gzip", "compress/zlib", "compress/flate"} {
		add(pkg, "Writer", "Write Flush Close Reset", writesRecv)
	}
	add("compress/gzip", "Reader", "Read Reset", writesRecv)

	// The first Sum, Sum64, or Seed of a Hash without a seed changes it. Later calls do not.
	add("hash/maphash", "Hash", "Write WriteByte WriteString Reset SetSeed", writesRecv)
	add("hash/maphash", "Hash", "Sum Sum64 Seed", readsRecv)
	for _, recv := range []string{"SHA3", "SHAKE"} {
		add("crypto/sha3", recv, "Write UnmarshalBinary", writesRecv, reads(1, Elements))
		add("crypto/sha3", recv, "Reset", writesRecv)
		// These change only a hash that no function New made.
		add("crypto/sha3", recv, "BlockSize MarshalBinary AppendBinary", readsRecv)
	}
	add("crypto/sha3", "SHA3", "Sum Size Clone", readsRecv)
	add("crypto/sha3", "SHAKE", "Read", writesRecv, writes(1, Elements))
	return model
}()

// IsPure reports whether path is a package of the standard library whose functions
// neither wait for a goroutine nor order the accesses of two goroutines, except through
// the functions and the interfaces that they get. A lock that they use internally, as
// package log does, is not a means to order the accesses of the caller.
//
// The result is false for the packages whose functions are pure for some analyses only.
// Such an analysis has its own list of them.
func IsPure(path string) bool { return purePackages[path] }

var purePackages = map[string]bool{
	"bytes": true, "cmp": true,
	"crypto/hmac": true, "crypto/md5": true, "crypto/sha1": true, "crypto/sha256": true, "crypto/sha512": true, "crypto/subtle": true,
	"encoding/ascii85": true, "encoding/base32": true, "encoding/base64": true, "encoding/binary": true, "encoding/hex": true, "encoding/pem": true,
	"errors": true, "fmt": true,
	"hash": true, "hash/adler32": true, "hash/crc32": true, "hash/crc64": true, "hash/fnv": true, "hash/maphash": true,
	"html": true, "log": true, "maps": true,
	"math": true, "math/big": true, "math/bits": true, "math/cmplx": true, "math/rand": true, "math/rand/v2": true,
	"net/netip": true, "net/url": true, "path": true, "path/filepath": true, "regexp": true,
	"slices": true, "sort": true, "strconv": true, "strings": true, "time": true,
	"unicode": true, "unicode/utf16": true, "unicode/utf8": true,
}

// IsTimerChannel reports whether package time sends on the channel ch: the channel of a
// time.Timer or a time.Ticker, or the result of a function such as time.After. A receive
// from it does not wait for a goroutine of the program, and orders nothing in it.
func IsTimerChannel(ch ssa.Value) bool {
	switch x := ch.(type) {
	case *ssa.UnOp:
		if f, ok := x.X.(*ssa.FieldAddr); ok {
			owner := types.Unalias(f.X.Type().Underlying().(*types.Pointer).Elem())
			return TypeIs(owner, "time.Timer") || TypeIs(owner, "time.Ticker")
		}
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && callee.Object() != nil && callee.Object().Pkg() != nil && callee.Object().Pkg().Path() == "time"
	}
	return false
}

// stdlibPkgs has the public packages of the standard library.
var stdlibPkgs = func() map[string]bool {
	pkgs := make(map[string]bool)
	for _, path := range strings.Fields(`
	archive/tar archive/zip bufio bytes cmp compress/bzip2 compress/flate compress/gzip compress/lzw compress/zlib container/heap
	container/list container/ring context crypto crypto/aes crypto/cipher crypto/des crypto/dsa crypto/ecdh crypto/ecdsa crypto/ed25519
	crypto/elliptic crypto/fips140 crypto/hkdf crypto/hmac crypto/hpke crypto/md5 crypto/mldsa crypto/mlkem crypto/mlkem/mlkemtest
	crypto/pbkdf2 crypto/rand crypto/rc4 crypto/rsa crypto/sha1 crypto/sha256 crypto/sha3 crypto/sha512 crypto/subtle crypto/tls crypto/x509
	crypto/x509/pkix database/sql database/sql/driver debug/buildinfo debug/dwarf debug/elf debug/gosym debug/macho debug/pe debug/plan9obj
	embed encoding encoding/ascii85 encoding/asn1 encoding/base32 encoding/base64 encoding/binary encoding/csv encoding/gob encoding/hex
	encoding/json encoding/json/jsontext encoding/json/v2 encoding/pem encoding/xml errors expvar flag fmt go/ast go/build
	go/build/constraint go/constant go/doc go/doc/comment go/format go/importer go/parser go/printer go/scanner go/token go/types go/version
	hash hash/adler32 hash/crc32 hash/crc64 hash/fnv hash/maphash html html/template image image/color image/color/palette image/draw
	image/gif image/jpeg image/png index/suffixarray io io/fs io/ioutil iter log log/slog log/syslog maps math math/big math/bits math/cmplx
	math/rand math/rand/v2 mime mime/multipart mime/quotedprintable net net/http net/http/cgi net/http/cookiejar net/http/fcgi
	net/http/httptest net/http/httptrace net/http/httputil net/http/pprof net/mail net/netip net/rpc net/rpc/jsonrpc net/smtp net/textproto
	net/url os os/exec os/signal os/user path path/filepath plugin reflect regexp regexp/syntax runtime runtime/cgo runtime/coverage
	runtime/debug runtime/metrics runtime/pprof runtime/race runtime/trace slices sort strconv strings structs sync sync/atomic syscall
	testing testing/cryptotest testing/fstest testing/iotest testing/quick testing/slogtest testing/synctest text/scanner text/tabwriter
	text/template text/template/parse time time/tzdata unicode unicode/utf16 unicode/utf8 unique unsafe uuid weak
`) {
		pkgs[path] = true
	}
	return pkgs
}()

// IsStdlibPkg reports whether pkgPath is a Go standard library package. The first element of the path is not sufficient: a project can have
// the module path "container". A package of a newer Go version, which the list does not have, is the same as a package of a different
// module: each rule then needs the code of the package, or its facts, for a proof.
func IsStdlibPkg(pkgPath string) bool {
	public, _, isInternal := strings.Cut("/"+pkgPath+"/", "/internal/")
	return stdlibPkgs[strings.Trim(public, "/")] || isInternal && (public == "" || public == "/go") // no public package has the path "go"
}
