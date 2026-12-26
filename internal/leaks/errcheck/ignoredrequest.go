package errcheck

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// storesStruct matches the calls that store all fields of a struct in a database. Updates of gorm ignores empty fields.
	storesStruct = engine.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)":    "Create Save",
		"(*go.mongodb.org/mongo-driver/v*/mongo.Collection)": "InsertOne ReplaceOne",
	})
	// storesColumn matches the method of gorm that stores one value.
	storesColumn = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Update UpdateColumn"})
	// runsInsert matches the calls that can run an INSERT with a result.
	runsInsert = engine.NewFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) (*github.com/jmoiron/sqlx.Tx)":                       "QueryRow QueryRowContext QueryRowx QueryRowxContext",
		"(*github.com/jackc/pgx/v*.Conn) (*github.com/jackc/pgx/v*/pgxpool.Pool) (github.com/jackc/pgx/v*.Tx) (*github.com/jackc/pgx/v*/pgxpool.Conn)": "QueryRow",
	})
	// changesText matches the names of functions that get a text to make a different text, and accept an empty text.
	changesText = inspect.NameWords{Contains: inspect.Words("hash encrypt slug")}
	// writesData matches the names of functions that write the data, for example in the reply.
	writesData = inspect.NameWords{Contains: inspect.Words("json encode marshal render print xml html")}
)

// CheckIgnoredRequestErrors reports the handlers that ignore the error of a call that reads a request, and store the data:
//
//	var user User
//	json.NewDecoder(r.Body).Decode(&user)
//	db.Create(&user) // an empty user, if the JSON is wrong
//
// The rule is silent if the function possibly refuses empty data.
func CheckIgnoredRequestErrors(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, fill *ssa.Call, _ string) {
		if !inspect.FillsFromRequest(fill) || isUsed(fill) {
			return
		}
		data := filledStruct(fill)
		if data == nil || inspect.HasMethod(data.Type(), "BeforeCreate", "BeforeSave", "UnmarshalJSON") {
			return
		}
		r := requestData{c, data, fill}
		stored, row := r.stored(fn)
		if stored == nil || r.hasOtherData() || r.examines(engine.Frame(fn), changesText) != nil {
			return
		}
		if row != nil && (requestData{c, row, fill}).examines(engine.Frame(fn), changesText) != nil || r.isFound(stored) {
			return
		}
		short := engine.CalleeOf(&fill.Call).Name()
		f := c.Emit(fn, report.RuleIgnoredRequest, fill.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the handler ignores the error of "+short+" and stores the data",
			"the handler ignores the error of "+short+", so for a request that it cannot read it stores empty fields at "+c.At(stored.Pos())+"; examine the error and send the status 400",
			[]report.Evidence{
				{Pos: fill.Pos(), Label: "the handler ignores the error of this call"},
				{Pos: stored.Pos(), Label: "the handler stores the data here", Kind: report.StepConflict},
			})
		if call, ok := r.examines(engine.Frame(fn), inspect.NameWords{}).(*ssa.Call); ok {
			f.Guess(engine.CalleeOf(&call.Call).Name())
		}
	})
}

// isUsed reports whether the code uses the result of call.
func isUsed(call *ssa.Call) bool {
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		_, isDebug := ref.(*ssa.DebugRef)
		return !isDebug
	})
}

// filledStruct returns the variable that the call fill fills, or nil.
func filledStruct(fill *ssa.Call) *ssa.Alloc {
	args := inspect.ArgsOf(&fill.Call)
	for _, arg := range args {
		if data, ok := inspect.MadeFrom(arg).(*ssa.Alloc); ok && isOneEntry(data.Type()) {
			return data
		}
	}
	return nil
}

// A requestData is a struct that a handler fills from a request.
type requestData struct {
	c    *inspect.Checker
	data *ssa.Alloc
	fill *ssa.Call
}

// isField reports whether v reads a field of the struct.
func (r requestData) isField(v ssa.Value) bool {
	load, ok := engine.Origin(inspect.Unconverted(inspect.MadeFrom(v))).(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, isField := load.X, false
	for range engine.MaxSteps {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			break
		}
		addr, isField = engine.Origin(field.X), true
	}
	return isField && addr == ssa.Value(r.data)
}

// isStruct reports whether v is the struct or its address.
func (r requestData) isStruct(v ssa.Value) bool {
	v = inspect.MadeFrom(v)
	if load, ok := v.(*ssa.UnOp); ok {
		v = engine.Origin(load.X)
	}
	return v == ssa.Value(r.data)
}

// stored returns a call in fn that stores the struct or its fields in a database after the call that fills it, or nil. row is
// the different struct that the call stores, if the code copied the fields to it.
func (r requestData) stored(fn *ssa.Function) (stored *ssa.Call, row *ssa.Alloc) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !engine.Dominates(r.fill, call) {
			return false
		}
		if r.isStoredBy(call) {
			stored = call
		} else if storesStruct.HasFunc(engine.CalleeOf(&call.Call)) {
			for _, arg := range inspect.ArgsOf(&call.Call) {
				if copied := r.copiedTo(arg); copied != nil {
					stored, row = call, copied
				}
			}
		}
		return stored != nil
	})
	return stored, row
}

// isStoredBy reports whether call stores the struct or one of its fields.
func (r requestData) isStoredBy(call *ssa.Call) bool {
	callee, args := engine.CalleeOf(&call.Call), inspect.ArgsOf(&call.Call)
	switch {
	case storesStruct.HasFunc(callee):
		return slices.ContainsFunc(args, r.isStruct)
	case storesColumn.HasFunc(callee):
		return len(args) > 0 && r.isField(args[len(args)-1])
	case runsChange.HasFunc(callee), runsInsert.HasFunc(callee):
		at := slices.IndexFunc(args, func(arg ssa.Value) bool { return inspect.IsString(arg.Type()) })
		if at < 0 || at+1 >= len(args) {
			return false
		}
		text, _ := inspect.StringConst(args[at])
		text = strings.ToUpper(text)
		if strings.Contains(text, "COALESCE") || strings.Contains(text, "NULLIF") {
			return false // the statement possibly ignores an empty text
		}
		switch inspect.FirstWord(strings.TrimSpace(text)) {
		case "INSERT":
			return slices.ContainsFunc(args[at+1:], r.isField)
		case "UPDATE": // the first argument is a new value, if it is not in the condition
			before, _, _ := strings.Cut(text, "WHERE")
			return strings.ContainsAny(before, "?$") && r.isField(args[at+1])
		}
	}
	return false
}

// copiedTo returns the variable of v, if it is a different struct that gets a field of the request, as in
// User{Name: req.Name}, or nil.
func (r requestData) copiedTo(v ssa.Value) *ssa.Alloc {
	v = inspect.MadeFrom(v)
	if load, ok := v.(*ssa.UnOp); ok {
		v = engine.Origin(load.X)
	}
	row, ok := v.(*ssa.Alloc)
	if !ok || inspect.HasMethod(row.Type(), "BeforeCreate", "BeforeSave") || !r.fillsRow(row) {
		return nil
	}
	return row
}

// fillsRow reports whether the code stores a field of the request in a field of row, or of the literal that it copies to row.
func (r requestData) fillsRow(row *ssa.Alloc) bool {
	return slices.ContainsFunc(*row.Referrers(), func(ref ssa.Instruction) bool {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(row) {
			literal := inspect.CopiedLiteral(store)
			return literal != nil && literal != row && r.fillsRow(literal)
		}
		field, ok := ref.(*ssa.FieldAddr)
		return ok && slices.ContainsFunc(*field.Referrers(), func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			return ok && store.Addr == ssa.Value(field) && r.isField(store.Val)
		})
	})
}

// hasOtherData reports whether the struct can have data before the call that fills it, such as default values or a row of the
// database. Wrong JSON then does not change this data.
func (r requestData) hasOtherData() bool {
	return slices.ContainsFunc(*r.data.Referrers(), func(ref ssa.Instruction) bool {
		if !inspect.CanFollow(ref, r.fill) {
			return false
		}
		switch x := ref.(type) {
		case *ssa.FieldAddr:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return inspect.CanFollow(use, r.fill) })
		case *ssa.MakeInterface:
			return slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				return use != ssa.Instruction(r.fill) && inspect.CanFollow(use, r.fill)
			})
		case *ssa.Store:
			return !inspect.IsConst(x.Val) // User{} has no data
		case *ssa.DebugRef:
			return false
		}
		return true
	})
}

// examines returns the instruction of fn, or of a function literal in it, with which the code possibly refuses the data, or nil.
// The instruction compares a field, or gives the data to a function that is not known and that can refuse it. The functions with
// the names accepts do not refuse it.
func (r requestData) examines(fn *ssa.Function, accepts inspect.NameWords) (found ssa.Instruction) {
	if engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		found = instr
		switch x := instr.(type) {
		case *ssa.BinOp:
			switch x.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				return r.isFrom(x.X, 0) || r.isFrom(x.Y, 0)
			}
		case *ssa.If:
			return r.isField(x.Cond)
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if x == r.fill || r.isStoredBy(x) || callee != nil && (accepts.Matches(callee.Name()) || writesData.Matches(callee.Name()) || isDatabase(callee.FullName())) {
				return false
			}
			return (inspect.IsBuiltin(&x.Call, "len") || inspect.CanRefuse(x)) &&
				slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool { return r.isStruct(arg) || r.isField(arg) })
		}
		return false
	}) {
		return found
	}
	for _, inner := range fn.AnonFuncs {
		if found := r.examines(inner, accepts); found != nil {
			return found
		}
	}
	return nil
}

// isFound reports whether stored runs only after the code found an entry with a field of the request, as in
// db.First(&owner, post.OwnerID). There is usually no entry for an empty field.
func (r requestData) isFound(stored *ssa.Call) (found bool) {
	engine.Conditions(stored, func(branch *ssa.If, holds bool) {
		x, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !engine.IsNilConst(x.Y) || !inspect.IsError(x.X.Type()) || holds != (x.Op == token.EQL) {
			return
		}
		lookup := errorMaker(x.X)
		if lookup == nil || !readsEntry.HasFunc(engine.CalleeOf(&lookup.Call)) {
			return
		}
		for range engine.MaxSteps { // the calls of a chain, such as Where(...).First(...)
			found = found || slices.ContainsFunc(inspect.ArgsOf(&lookup.Call), r.isField)
			before, ok := inspect.ReceiverOf(&lookup.Call).(*ssa.Call)
			if !ok {
				return
			}
			lookup = before
		}
	})
	return found
}

// isFrom reports whether the code makes v from the data, as in len(strings.TrimSpace(user.Name)). depth is the number of calls
// around v.
func (r requestData) isFrom(v ssa.Value, depth int) bool {
	if r.isField(v) || r.isStruct(v) {
		return true
	}
	call, ok := engine.Origin(v).(*ssa.Call)
	return ok && depth < 3 && slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool { return r.isFrom(arg, depth+1) })
}

// isDatabase reports whether fullName is that of a function of a package for a database.
func isDatabase(fullName string) bool {
	return slices.ContainsFunc([]string{"database/sql.", "/gorm.", "/mongo.", "/sqlx.", "/pgx/", "/pgxpool."}, func(part string) bool {
		return strings.Contains(fullName, part)
	})
}
