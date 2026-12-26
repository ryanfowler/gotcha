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
package outcome
