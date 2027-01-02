package facts

import (
	"cmp"
	"go/token"
	"slices"
)

// Helper is the fact that a function gets something and gives it to its caller, who must
// release it.
type Helper struct {
	// Resource is the ID of the kind of resource, or "" for an HTTP response.
	Resource string
	// Found is the index of the result that is false if the function gives nothing and
	// no error, or 0.
	Found int
	// Nothing is true if a return gives nothing and no error, and no result tells it.
	Nothing bool
	// Context tells which context the function uses to get the resource. After its end, the function gives only an error, and
	// this end also releases a result set or a transaction. It is 0 if there is none, i+1 for the context in the parameter i,
	// with the receiver, and -1 if the function does not show it.
	Context int
}

func (*Helper) AFact() {}

// CommandUse is the fact that a function gets commands, which are parameters of the type *exec.Cmd, and tells what it does with them. Each
// number is the index of a parameter, and the receiver is the first one. A function without this fact proves nothing about its commands.
type CommandUse struct {
	// Pipes has the command whose StdoutPipe or StderrPipe gives the first result of the function. It has no element if there is none.
	Pipes []int
	// Starts has the commands that started at each return, apart from the returns after which their pipes are closed.
	Starts []int
	// StartsIfNil is like Starts, but only for the returns that possibly give no error.
	StartsIfNil []int
	// MayStart has the commands that the code of the function starts on some path. Unlike the other fields, it is not about each run.
	MayStart []int
	// Waits has the commands whose pipes are closed at each return, if they started before the call.
	Waits []int
	// Runs has the commands whose pipes are closed at each return, if they did not start before the call.
	Runs []int
	// FailsClosed has the commands whose pipes are closed if the function gives an error, if they did not start before the call.
	FailsClosed []int
}

func (*CommandUse) AFact() {}

// NilWithError is the fact that the first result of a function is nil each time that the
// function gives an error.
type NilWithError struct{}

func (*NilWithError) AFact() {}

// NeverFails is the fact that the last result of a function is an error, but that this error is always nil. If Unless is
// not empty, the function gets functions in the parameters with these indexes, also as the elements of a slice, and the error is always nil
// if none of them gives an error. The error is possibly not nil if one of the parameters Objects is nil.
type NeverFails struct{ Unless, Objects []int }

func (*NeverFails) AFact() {}

// GivesNeverFailing is the fact that the only result of a function is a function that never gives an error.
type GivesNeverFailing struct{}

func (*GivesNeverFailing) AFact() {}

// CanFail is the fact that a function can give an error for a reason outside of the program, such as a failure of the
// operating system or of a server. A failure needs all the conditions of one of the ways. For a way without a condition, each
// call can fail.
type CanFail struct {
	Ways []FailureWay
	// OnlyNamed is true if the code shows no failure with an error that is not in a package variable. It is also true for a function that is
	// not exported, because nobody examines this.
	OnlyNamed bool
}

func (*CanFail) AFact() {}

// FailureWay is one way to a failure.
type FailureWay struct{ Needs []FailureNeed }

// FailureNeed is a condition about an argument.
type FailureNeed struct {
	Kind FailureKind
	// Param is the index of the parameter. The receiver is the first one. For a function literal, -1 is the first parameter of the
	// function around it, -2 is the second one, and so on.
	Param int
	Field string // the condition is about this field of the argument, if it is not empty
	// Method is the method that must fail, for the kind NeedsFailure and an interface. It is empty if it is not known. For NeedsSuccess, it is
	// the method that must succeed.
	Method string
	Value  string // the constant of the kinds NeedsEqual and NeedsOther, as constant.Value.ExactString gives it
}

// FailureKind is the kind of a FailureNeed.
type FailureKind uint8

const (
	// NeedsFailure: the argument is an object that works with something outside of the program, a function that can fail, or an
	// error that is not nil.
	NeedsFailure FailureKind = iota
	// NeedsUnknown: the function has a condition about the data of the argument. Thus the caller must not know these data.
	NeedsUnknown
	// NeedsEqual: the argument is equal to the constant Value.
	NeedsEqual
	// NeedsOther: the argument is not equal to the constant Value.
	NeedsOther
	// NeedsData: the argument is a text from outside of the program, such as the content of a file. The function gives an error for
	// some texts.
	NeedsData
	// NeedsSuccess: the argument is a function, or an object with a method, that can give no error. Only a success needs this.
	NeedsSuccess
)

// AlwaysFails is the fact that a function never gives a nil error, or that a package variable always has an error. If Params is
// not empty, one of these parameters must be an error that is not nil, as for a function that adds text to an error. Or one of the
// parameters Nils must be nil, as the context of http.NewRequestWithContext. See FailureNeed.Param for the numbers.
type AlwaysFails struct {
	Params, Nils []int
	// OnThisPlatform tells that the package has files for other builds. Such a file can have a different body for the function, or for one
	// that it calls.
	OnThisPlatform bool
}

// ForAll reports whether the function gives an error for all arguments.
func (a *AlwaysFails) ForAll() bool { return len(a.Params) == 0 && len(a.Nils) == 0 }

func (*AlwaysFails) AFact() {}

// SeldomSucceeds is the fact that a function with an error as its last result does not give nil for all arguments. If Never is true, the
// code shows no run that gives nil. Else, a run with the needs does.
type SeldomSucceeds struct {
	Never bool
	Needs []FailureNeed
}

func (*SeldomSucceeds) AFact() {}

// HoldsObject is the fact that a package variable with an interface type always holds one object without data, such as io.Discard. Methods
// has its methods that give an error, and Failing those that can fail if their arguments do.
type HoldsObject struct{ Methods, Failing []string }

func (*HoldsObject) AFact() {}

// ForwardsResponse is the fact that a function gives the response of an HTTP server as its result with the index Result, and does not examine
// it: the server selects its status.
type ForwardsResponse struct{ Result int }

func (*ForwardsResponse) AFact() {}

// NilWithoutError is the fact that a function can give nil as its first result and no error, for a reason that
// its arguments do not show.
type NilWithoutError struct {
	// Sure is true if something outside of the program surely leads to the nil result.
	Sure bool
	// NoEntry is true if this is the answer of a server that it does not have the value. The program does not control the server, so an earlier
	// call does not show that the value exists.
	NoEntry bool
}

func (*NilWithoutError) AFact() {}

// NilPointerError is the fact that the last result of a function is a pointer of an error type, and
// that the function can give nil for it.
type NilPointerError struct {
	// If OnlyFor is not empty, the function gives nil only if its parameter with the index Param is equal to this
	// constant, such as the code of a success.
	OnlyFor string
	Param   int
}

func (*NilPointerError) AFact() {}

// CallsAgain is the fact that a function calls a function that it gets as a parameter again after it gave an error. Params has
// the indices of these parameters; the receiver is the first parameter of a method.
type CallsAgain struct{ Params []int }

func (*CallsAgain) AFact() {}

// NeedsContext is the fact that a function fails if its context already ended.
type NeedsContext struct{}

func (*NeedsContext) AFact() {}

// IgnoresContext is the fact that a function works in the same way if its context already ended: it
// uses only the values of the context. For a method of an interface, the fact is about all its
// implementations in the package of the interface.
type IgnoresContext struct{}

func (*IgnoresContext) AFact() {}

// EnvSource is a set of sources of the environment of a program.
type EnvSource uint8

const (
	EnvProcess EnvSource = 1 << iota // the variables of os.Getenv
	EnvViper                         // the package viper
)

// EnvUse is the fact that a function does something with the environment.
type EnvUse struct {
	Loads    EnvSource // the function, or one that it uses, reads a file into these sources
	Prepares EnvSource // the function, or one that it uses, can give values to these sources
	Reads    EnvSource // the function gives a value of these sources to its caller
	Param    int       // the index of the parameter that has the name of this value
}

func (*EnvUse) AFact() {}

// EarlyEnv is the fact that a package uses the environment while the program initializes its packages.
type EarlyEnv struct {
	Prepares EnvSource
	Reads    []EarlyRead
	Changes  []string // the variables of other packages that the package can change later, such as example.com/auth.Key
}

func (*EarlyEnv) AFact() {}

// EarlyRead is a package variable that gets its value from the environment.
type EarlyRead struct {
	Source  EnvSource
	Key     string // the name in the environment
	Package string
	Var     string
	At      string // the file and the line
}

// TextPlace is a place where a text can do harm if a client selects it.
type TextPlace uint8

const (
	InSQL        TextPlace = iota // a part of an SQL statement
	InPath                        // directly after a folder in the path of a file
	InCommand                     // a part of a command for a shell, but not the name of a program
	AsCommand                     // a full command for a shell
	InServedPath                  // as InPath, but http.ServeFile sends the file
	AsGitOption                   // an argument of git that can be the option --output
	AsSSHOption                   // an argument of ssh that can be the option -oProxyCommand
	InMailHeader                  // a part of a header line of an email
	AsMail                        // a full email, with its header lines
	InHost                        // at the start of the host in the address of a request to a different server
)

// TextUses is the fact that a function puts text parameters at places where they can do harm, and does not examine them.
// For a method of an interface, the fact is about all its implementations in the package of the interface.
type TextUses struct{ Uses []TextUse }

// TextUse tells the place at which a function puts one parameter.
type TextUse struct {
	Param int    // the index of the parameter, or Receiver
	Path  string // the place of the text in the parameter, a textflow.Path
	Place TextPlace
	At    string // the package, the file, and the line, as in web/login.go:12
	Whole bool   // the function adds no other text to it
}

func (*TextUses) AFact() {}

// Find returns the use of the text at path in a parameter at a place. The fact can be nil.
func (t *TextUses) Find(param int, path string, place TextPlace) (use TextUse, ok bool) {
	if t != nil {
		for _, use := range t.Uses {
			if use.Param == param && use.Path == path && use.Place == place {
				return use, true
			}
		}
	}
	return TextUse{}, false
}

// These numbers are used in place of the index of a parameter.
const (
	Receiver    = -1
	FromRequest = -2 // the function reads the text from a request
)

// TextFlow is the fact that a function gives texts from a request or from its parameters to its caller, and does not examine them.
type TextFlow struct {
	Results []TextResult
	Fills   []int // the parameters that the function fills from a request
}

// TextResult tells the origin of the text at one place in a result. Path and ParamPath are of the type textflow.Path.
type TextResult struct {
	Result    int
	Path      string
	Param     int // the index of the parameter, Receiver, or FromRequest
	ParamPath string
	At        string // the place that reads the request, as in web/login.go:12
	Whole     bool   // the function adds no other text to it
	Starts    bool   // no other text is before it, or only a scheme such as https://
}

func (*TextFlow) AFact() {}

// FieldUses is the fact that a function uses only some parts of the structs in its parameters.
type FieldUses struct {
	Params [][]string // for the receiver and each parameter, the paths of these parts, of the type textflow.Path
}

func (*FieldUses) AFact() {}

// RunsArguments is the fact that a function starts a program with the arguments in a parameter with the type []string, and
// does not examine them.
type RunsArguments struct {
	Param  int               // the index of the parameter
	Before []ProgramArgument // the program, and the arguments before those of the parameter
	At     string            // the package, the file, and the line, as in web/login.go:12
}

// ProgramArgument is a constant text, or a parameter of the function that starts the program.
type ProgramArgument struct {
	Text  string
	Param int // the index of the parameter, or a negative number if Text is the argument
}

func (*RunsArguments) AFact() {}

// UsesMemory is the fact that a function gets as much memory as a parameter tells, and does not limit it.
// For a method of an interface, the fact is about all its implementations in the package of the interface.
type UsesMemory struct{ Params []MemoryParameter }

// MemoryParameter is a parameter that tells the quantity of memory.
type MemoryParameter struct {
	Param int // the index of the parameter
	Kind  MemoryKind
	At    string // the package, the file, and the line, as in web/login.go:12
}

// MemoryKind tells how a value decides the quantity of memory.
type MemoryKind uint8

const (
	MemorySize       MemoryKind = iota // the value is a number, the size
	MemoryDecompress                   // the function decompresses the value
	MemoryImage                        // the function decodes the value as an image, whose header tells the size
)

func (*UsesMemory) AFact() {}

// PasswordResult is the fact that a function reads a person from a database, and that its result has the password. For a
// method of an interface, the fact is about all its implementations in the package of the interface.
type PasswordResult struct {
	Result int    // the index of the result
	At     string // the file and the line that reads the person
}

func (*PasswordResult) AFact() {}

// JSONReply is the fact that a function sends parameters to a client as JSON, and does not change them.
type JSONReply struct {
	Params []int // the indices of the parameters, without the receiver
}

func (*JSONReply) AFact() {}

// HashesPassword is the fact that a function gives the hash of bcrypt for a parameter, and an error if the text is too long.
type HashesPassword struct {
	Param int // the index of the parameter
}

func (*HashesPassword) AFact() {}

// UsesSQLite is the fact that a package is a driver for SQLite, or needs one.
type UsesSQLite struct{}

func (*UsesSQLite) AFact() {}

// RequestPanics is the fact that a package has handlers in which a request can cause a panic, or code that prevents that
// such a panic stops the server. It is for the server frameworks that do not recover from a panic of a handler.
type RequestPanics struct {
	Servers []ServerPanics
}

// ServerPanics is the part of RequestPanics for one framework.
type ServerPanics struct {
	Framework string
	Sites     []PanicSite
	Recovers  bool     // the package recovers from the panic of a handler
	Examines  []string // the keys of the parts of a request that the package examines, for example in a middleware
}

// PanicSite is a place at which a request can cause a panic.
type PanicSite struct {
	At    string // the package, the file, and the line, as in web/login.go:12
	Cause string // what the request must be like, as a part of a sentence
	Key   string // the part of the request that a middleware possibly examines before, or ""
}

func (*RequestPanics) AFact() {}

// GuessableTexts is the fact that a package has functions whose result an attacker can guess, because it contains random
// numbers of math/rand with a seed such as the time.
type GuessableTexts struct {
	Funcs []GuessableText // sorted by the name
}

// GuessableText is one function of GuessableTexts.
type GuessableText struct {
	Func   string // the full name, as in example.com/util.RandomString
	At     string // the package, the file, and the line of the random number, as in util/random.go:12
	Global bool   // the number comes from the functions of math/rand, for which Go 1.24 ignores the seed
	Named  bool   // the name of a function already tells that the result is a secret
}

func (*GuessableTexts) AFact() {}

// RedirectCheck is the fact that a function examines the address of a redirect, but accepts an address of a different website.
type RedirectCheck struct {
	Param   int    // the index of the parameter with the address, without the receiver, or RedirectOfRequest
	Accepts string // the address that the function accepts, as in /\evil.example
}

// RedirectOfRequest is the Param of a function that reads the address from a request.
const RedirectOfRequest = -1

func (*RedirectCheck) AFact() {}

// UnlimitedReads is the fact that a function, or code that uses its parameters later, reads a length from a parameter and
// makes a buffer of this size without a limit.
type UnlimitedReads struct {
	Reads []UnlimitedRead // sorted by the parameter and the buffer
}

// UnlimitedRead is one buffer for one parameter.
type UnlimitedRead struct {
	Param int    // the index of the parameter; the receiver of a method has the index 0
	At    string // the path of the package, the file, and the line of the buffer, as in example.com/proto/frame.go:12
	// After has the sorted names of the exported functions that make the buffer, if the function with the parameter only
	// keeps the reader for them. An example is Decode for the parameter of NewDecoder.
	After []string
}

func (*UnlimitedReads) AFact() {}

// Add adds read, if the fact does not have this buffer for this parameter.
func (u *UnlimitedReads) Add(read UnlimitedRead) {
	index, found := slices.BinarySearchFunc(u.Reads, read, func(a, b UnlimitedRead) int {
		return cmp.Or(cmp.Compare(a.Param, b.Param), cmp.Compare(a.At, b.At))
	})
	if !found {
		u.Reads = slices.Insert(u.Reads, index, read)
	}
}

// MayStop is the fact that a run of a function can end the program or the goroutine, or panic, so that the function does not
// return. If Only is not empty, this needs one of its conditions.
type MayStop struct {
	Only []StopCondition
	// Unwinds is true if a run can panic or end the goroutine. The deferred calls of the callers then run, but not if the process exits.
	Unwinds bool
	// Exits is true if a run can end the process, or if the code does not show how it stops.
	Exits bool
}

func (*MayStop) AFact() {}

// JudgesParams is the fact that a function possibly does not return because of the parameters: an error, or a value that can tell about one. It
// also counts a method of an interface that gets them, if the code does not show which function this is. The list is in increasing order.
type JudgesParams struct{ List []int }

func (*JudgesParams) AFact() {}

// StopCondition compares a parameter of a function with a constant: a number, or a bool with the value 0 or 1.
type StopCondition struct {
	Param int // the receiver is the first one
	Op    token.Token
	Value int64
}
