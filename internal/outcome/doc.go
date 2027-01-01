// Package outcome tells which branches of a function the program can surely take.
//
// A finding is proven only if a run can follow its path. Some branches depend on something outside of the program,
// such as the failure of a read. For each of them, a run exists that takes it, whatever the other branches do. Other
// branches depend on a value that the function gets, such as a parameter or a field. Possibly, the program never has the
// value that the path needs, because other code refuses it:
//
//	if !valid(mode) {
//		return errMode
//	}
//	f, err := os.Open(name)
//	...
//	switch mode {
//	case "read", "write":
//		return f.Close()
//	}
//	return errMode // the program does not get here
//
// Such a branch is open. A path through an open branch is no proof, unless the defect occurs on each side of the branch;
// see Sure.
//
// The conditions of a function relate to each other. Walk is the one search for a way through a function: each place of
// the search has the facts that the way to it knows, such as "err is nil" or "the status is not 204". A step that these
// facts exclude is no step of the way. If an earlier condition examined a value in a way that the facts cannot express, a
// later branch about this value is open. The search has a limit for the number of its places. In a function with more of
// them, Walk searches again without the facts: it finds each way, and each branch about data is open.
//
// The result of a helper function can tell if an argument is nil: after isOpen(f), f is not nil if each return of isOpen with a nil file gives
// false. Only the code of the helper itself tells this, and not the functions that it calls. A result that this code does not decide tells nothing.
//
// The same search tells whether a call can fail for a reason outside of the program; see CanFail. It looks for a run of the
// callee that starts at a failure and returns an error, and it adds what the arguments of the call decide. The first search does
// not know the conditions on the way, because it is fast. If the conditions of the callee relate to each other, a second search
// that knows them must also find the run.
//
// A test of the error of a call has two sides. One side needs a failure. The other side needs a success, or a failure with a different
// error. A run exists for a side only if the code of the callee shows such a result for these arguments; see success.go. A callee
// without source, such as an interface method, can always succeed.
package outcome
