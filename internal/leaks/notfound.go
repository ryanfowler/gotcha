package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// neverNotFound has the calls that never give a not-found error. The key is the variable of the error. An empty result
// is not an error for these calls.
var neverNotFound = map[string]funcSet{
	"database/sql.ErrNoRows": newFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*database/sql.Stmt) (*github.com/jmoiron/sqlx.DB) " +
			"(*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Conn) (*github.com/jmoiron/sqlx.Stmt) (*github.com/jmoiron/sqlx.NamedStmt)": "Query QueryContext " +
			"Queryx QueryxContext Exec ExecContext Select SelectContext NamedQuery NamedQueryContext NamedExec NamedExecContext Prepare PrepareContext",
		"(*database/sql.Rows)":    "Scan Err Close",
		"github.com/jmoiron/sqlx": "Select SelectContext NamedQuery NamedQueryContext NamedExec NamedExecContext",
	}),
	"gorm.io/gorm.ErrRecordNotFound": newFuncSet(map[string]string{
		"(*gorm.io/gorm.DB)": "Find Create Save Update Updates Delete Count Pluck Exec Scan",
	}),
	"go.mongodb.org/mongo-driver/mongo.ErrNoDocuments":    neverNoDocuments,
	"go.mongodb.org/mongo-driver/v2/mongo.ErrNoDocuments": neverNoDocuments,
}

var neverNoDocuments = newFuncSet(map[string]string{
	"(*go.mongodb.org/mongo-driver/v*/mongo.Collection)": "Find Aggregate Update* Delete* Insert* Replace* CountDocuments Distinct",
	"(*go.mongodb.org/mongo-driver/v*/mongo.Cursor)":     "All Decode Err",
})

// neverRedisNil reports whether fn is a command whose reply for a missing key is an empty list, 0, or a number. A redis
// package has many types with these methods.
func neverRedisNil(fn *types.Func) bool {
	switch fn.Name() {
	case "HGetAll", "HKeys", "HVals", "HLen", "HExists", "HMGet", "MGet", "SMembers", "SIsMember", "SCard", "LRange", "LLen",
		"ZRange", "ZRevRange", "ZRangeByScore", "ZCard", "Keys", "Exists", "Del", "TTL", "PTTL", "Incr", "Expire":
		return fn.Signature().Recv() != nil && fn.Pkg() != nil && strings.HasSuffix(withoutVersion(fn.Pkg().Path()), "redis")
	}
	return false
}

// checkImpossibleNotFound reports the failures for a missing entry that never occur, because the call does not give a
// not-found error:
//
//	rows, err := db.Query(query, id)
//	if err == sql.ErrNoRows { // never; rows is empty
//		return errUnknownUser
//	}
//
// A comparison without a failure is useless, but it does no damage, as in if err != nil && err != sql.ErrNoRows.
func (c *checker) checkImpossibleNotFound() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				var err, target, result ssa.Value
				equal := true // the result for a not-found error
				switch x := instr.(type) {
				case *ssa.BinOp:
					if x.Op != token.EQL && x.Op != token.NEQ {
						continue
					}
					err, target, result, equal = x.X, x.Y, x, x.Op == token.EQL
				case *ssa.Call:
					if callee := calleeOf(&x.Call); !engine.FuncIs(callee, "errors.Is") {
						continue
					}
					err, target, result = x.Call.Args[0], x.Call.Args[1], x
				default:
					continue
				}
				name, never := notFoundError(target)
				if never == nil {
					err, target = target, err
					name, never = notFoundError(target)
				}
				if never == nil {
					continue
				}
				if made := errorMaker(err); made != nil && never(calleeOf(&made.Call)) && !continuesLookup(made) && failsFor(result, equal) {
					c.reportImpossibleNotFound(fn, instr, made, name)
				}
			}
		}
	}
}

// saysMissing reports whether text tells the user about a missing entry, such as "no such user" or "not found".
func saysMissing(text string) bool {
	text = strings.ToLower(text)
	if strings.Contains(text, "n't exist") || strings.Contains(text, "unknown") {
		return true
	}
	return saysAfter(text, "not ", nil) || saysAfter(text, "no ", words("row rows such result results record records"))
}

// saysAfter reports whether text has the words found or exist after start, or one of the words next directly
// after start.
func saysAfter(text, start string, next []string) bool {
	_, rest, ok := strings.Cut(text, start)
	if ok && (strings.Contains(rest, "found") || strings.Contains(rest, "exist")) {
		return true
	}
	for ; ok; _, rest, ok = strings.Cut(rest, start) {
		end := 0
		for end < len(rest) && isWordByte(rest[end]) {
			end++
		}
		if slices.Contains(next, rest[:end]) {
			return true
		}
	}
	return false
}

// logType matches a word in the full name of a function of a log package, or of a method of a logger.
var logType = nameWords{is: words("logrus logging zap log clog glog hclog klog slog zerolog"), ends: words("logger")}

// isLogger reports whether fullName is that of a function of a log package, or of a method of a logger.
func isLogger(fullName string) bool {
	notInWord := func(r rune) bool { return r > unicode.MaxASCII || !isWordByte(byte(r)) }
	return slices.ContainsFunc(strings.FieldsFunc(fullName, notInWord), logType.matches)
}

// failsFor reports whether the code that runs only if condition is equal to holds gives an error to the caller, or tells
// the user that the entry is missing.
func failsFor(condition ssa.Value, holds bool) bool {
	return slices.ContainsFunc(*condition.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp:
			return x.Op == token.NOT && failsFor(x, !holds)
		case *ssa.If:
			branch := x.Block().Succs[0]
			if !holds {
				branch = x.Block().Succs[1]
			}
			if len(branch.Preds) != 1 {
				return false
			}
			return anyInstr(x.Parent(), func(instr ssa.Instruction) bool {
				return branch.Dominates(instr.Block()) && tellsMissing(instr)
			})
		}
		return false
	})
}

// tellsMissing reports whether instr returns an error, or gives a call the status 404 or a text about a missing entry. A log
// is not such a call.
func tellsMissing(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Return:
		if len(x.Results) == 0 {
			return false
		}
		last := engine.ReturnedValue(x, len(x.Results)-1)
		if load, ok := last.(*ssa.UnOp); ok && load.Op == token.MUL {
			if _, ok := load.X.(*ssa.Alloc); ok { // the variable of a result, with a value that is not known
				return false
			}
		}
		if call, ok := last.(*ssa.Call); ok { // the reply of a web framework is not a failure
			callee := calleeOf(&call.Call)
			return callee != nil && isError(last.Type()) && makesError.matches(callee.Name())
		}
		return (isError(last.Type()) || isErrorPointer(last.Type())) && !isNilConst(last)
	case ssa.CallInstruction:
		if callee := calleeOf(x.Common()); callee != nil && writesLog(callee.Name()) && isLogger(callee.FullName()) {
			return false // only the log does not have the text
		}
		return slices.ContainsFunc(argsOf(x.Common()), func(arg ssa.Value) bool {
			k, ok := arg.(*ssa.Const)
			if !ok || k.Value == nil {
				return false
			}
			return k.Value.ExactString() == "404" || k.Value.Kind() == constant.String && saysMissing(constant.StringVal(k.Value))
		})
	}
	return false
}

// notFoundError returns the name of the not-found error that v is a copy of, and the calls that never give it. never is
// nil for a different value.
func notFoundError(v ssa.Value) (name string, never func(*types.Func) bool) {
	switch x := madeFrom(v).(type) {
	case *ssa.Const: // redis.Nil
		if x.Value != nil && x.Value.Kind() == constant.String && constant.StringVal(x.Value) == "redis: nil" {
			return "redis.Nil", neverRedisNil
		}
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok {
			if calls, ok := neverNotFound[variable.String()]; ok {
				return variable.Pkg.Pkg.Name() + "." + variable.Name(), calls.hasFunc
			}
		}
	}
	return "", nil
}

// errorMaker returns the call that gives the error, also through the field Error of gorm, and the methods Err and Result
// of a redis command. It returns nil if the error can come from more than one call.
func errorMaker(err ssa.Value) *ssa.Call {
	err = engine.Origin(err)
	switch x := err.(type) {
	case *ssa.Extract:
		err = x.Tuple
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			if field, ok := engine.FieldVar(addr); ok && field.Name() == "Error" {
				err = engine.Origin(addr.X)
			}
		}
	}
	made, ok := err.(*ssa.Call)
	if !ok || calleeOf(&made.Call) == nil {
		return nil
	}
	if name, on := methodCall(&made.Call); name == "Err" || name == "Result" {
		if command, ok := engine.Origin(on).(*ssa.Call); ok && calleeOf(&command.Call) != nil {
			return command
		}
	}
	return made
}

// continuesLookup reports whether call belongs to a chain of gorm in which an earlier call can give the not-found error,
// as in db.First(&user).Updates(values). The later calls keep this error.
func continuesLookup(call *ssa.Call) bool {
	for range engine.MaxSteps {
		_, on := methodCall(&call.Call)
		if on == nil {
			return false
		}
		before, ok := engine.Origin(on).(*ssa.Call)
		if !ok {
			return false
		}
		if name, _ := methodCall(&before.Call); name == "First" || name == "Take" || name == "Last" {
			return true
		}
		call = before
	}
	return false
}

func (c *checker) reportImpossibleNotFound(fn *ssa.Function, compare ssa.Instruction, made *ssa.Call, target string) {
	name := calleeOf(&made.Call).Name()
	c.emit(fn, report.RuleImpossibleNotFound, compare.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		name+" never gives "+target,
		"the error comes from "+name+" at "+c.at(made.Pos())+", which gives no error if there is no entry, so this check for "+target+" never finds a missing entry, and the failure never occurs; examine the result of "+name+" instead",
		[]report.Evidence{
			{Pos: made.Pos(), Label: "a missing entry is not an error for this call"},
			{Pos: compare.Pos(), Label: "this comparison always has the same result", Kind: report.StepConflict},
		})
}
