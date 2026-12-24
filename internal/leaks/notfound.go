package leaks

import (
	"go/constant"
	"go/token"
	"regexp"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// neverNotFound has the calls that never give a not-found error. The key is the variable of the error. An empty result
// is not an error for these calls.
var neverNotFound = map[string]*regexp.Regexp{
	"database/sql.ErrNoRows": regexp.MustCompile(`^\(\*(database/sql|github\.com/jmoiron/sqlx)\.\w+\)\.(Query|Queryx|Exec|Select|NamedQuery|NamedExec|Prepare)(Context)?$` +
		`|^\(\*database/sql\.Rows\)\.(Scan|Err|Close)$|^github\.com/jmoiron/sqlx\.(Select|NamedQuery|NamedExec)(Context)?$`),
	"gorm.io/gorm.ErrRecordNotFound":                      regexp.MustCompile(`^\(\*gorm\.io/gorm\.DB\)\.(Find|Create|Save|Updates?|Delete|Count|Pluck|Exec|Scan)$`),
	"go.mongodb.org/mongo-driver/mongo.ErrNoDocuments":    regexp.MustCompile(`^\(\*go\.mongodb\.org/mongo-driver/mongo\.(Collection\)\.(Find|Aggregate|(Update|Delete|Insert|Replace)\w+|CountDocuments|Distinct)|Cursor\)\.(All|Decode|Err))$`),
	"go.mongodb.org/mongo-driver/v2/mongo.ErrNoDocuments": regexp.MustCompile(`^\(\*go\.mongodb\.org/mongo-driver/v2/mongo\.(Collection\)\.(Find|Aggregate|(Update|Delete|Insert|Replace)\w+|CountDocuments)|Cursor\)\.(All|Decode|Err))$`),
}

// neverRedisNil matches the commands whose reply for a missing key is an empty list, 0, or a number.
var neverRedisNil = regexp.MustCompile(`redis(/v\d+)?\.\w+\)\.(HGetAll|HKeys|HVals|HLen|HExists|HMGet|MGet|SMembers|SIsMember|SCard|LRange|LLen|ZRange|ZRevRange|ZRangeByScore|ZCard|Keys|Exists|Del|TTL|PTTL|Incr|Expire)$`)

// checkImpossibleNotFound reports the comparisons with a not-found error that are never true:
//
//	rows, err := db.Query(query, id)
//	if err == sql.ErrNoRows { // never; rows is empty
func (c *checker) checkImpossibleNotFound() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				var err, target ssa.Value
				switch x := instr.(type) {
				case *ssa.BinOp:
					if x.Op != token.EQL && x.Op != token.NEQ {
						continue
					}
					err, target = x.X, x.Y
				case *ssa.Call:
					if callee := calleeOf(&x.Call); callee == nil || callee.FullName() != "errors.Is" {
						continue
					}
					err, target = x.Call.Args[0], x.Call.Args[1]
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
				if made := errorMaker(err); made != nil && never.MatchString(calleeOf(&made.Call).FullName()) && !continuesLookup(made) {
					c.reportImpossibleNotFound(fn, instr, made, name)
				}
			}
		}
	}
}

// notFoundError returns the name of the not-found error that v is a copy of, and the calls that never give it. never is
// nil for a different value.
func notFoundError(v ssa.Value) (name string, never *regexp.Regexp) {
	switch x := madeFrom(v).(type) {
	case *ssa.Const: // redis.Nil
		if x.Value != nil && x.Value.Kind() == constant.String && constant.StringVal(x.Value) == "redis: nil" {
			return "redis.Nil", neverRedisNil
		}
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok {
			return variable.Pkg.Pkg.Name() + "." + variable.Name(), neverNotFound[variable.String()]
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
		"the error comes from "+name+" at "+c.at(made.Pos())+", which gives no error if there is no entry, so this check for "+target+" always has the same result; examine the result of "+name+" instead",
		[]report.Evidence{
			{Pos: made.Pos(), Label: "a missing entry is not an error for this call"},
			{Pos: compare.Pos(), Label: "this comparison always has the same result", Kind: report.StepConflict},
		})
}
