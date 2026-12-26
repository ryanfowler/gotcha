package security

import (
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// givesEmptyText matches the functions that give an empty text if the request does not have the text. A parameter of the
	// path is normally not empty, because the route does not match then.
	givesEmptyText = engine.NewFuncSet(map[string]string{
		"(net/url.Values)":                    "Get",
		"(*net/http.Request)":                 "FormValue PostFormValue",
		"(*github.com/gin-gonic/gin.Context)": "Query PostForm",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "QueryParam FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Query FormValue",
	})
	// keepsEmpty matches the functions that give an empty text for an empty text.
	keepsEmpty = engine.NewFuncSet(map[string]string{"strings": "TrimSpace ToUpper ToLower"})
	// setsColumn matches the methods of gorm that get the name of a column and its new value.
	setsColumn = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Update UpdateColumn"})
	// scansRow matches the methods that store the columns of a row in variables.
	scansRow = engine.NewFuncSet(map[string]string{"(*database/sql.Row) (*database/sql.Rows) (github.com/jackc/pgx/v*.Row) (github.com/jackc/pgx/v*.Rows)": "Scan"})
	// namesLimit matches the names of data that shows whether a code is still valid.
	namesLimit = inspect.NameWords{Contains: inspect.Words("expir expiry valid used verified attempt until ttl sentat createdat updatedat")}
	// startsStatement has the words that start a full SQL statement.
	startsStatement = inspect.Words("SELECT INSERT UPDATE DELETE WITH")
	// namesFailure matches the names that namesLimit matches only by accident.
	namesFailure = inspect.NameWords{Contains: inspect.Words("invalid")}
	// namesPasswordChange matches the names of functions that make or store a new password. makesLogin and namesNewLogin match
	// together the names of functions that log a person in, such as GenerateJWT.
	namesPasswordChange = inspect.NameWords{Contains: inspect.Words("generatefrompassword hashpassword passwordhash hashandsalt updatepassword setpassword changepassword resetpassword")}
	namesNewLogin       = inspect.NameWords{Contains: inspect.Words("jwt token session signedstring")}
	makesLogin          = inspect.NameWords{Contains: inspect.Words("gen creat new issue sign make build start encode set save")}
	// savesRow matches the names of functions that store data in a database.
	savesRow = inspect.NameWords{Contains: inspect.Words("save update upsert exec replace insert create")}
	// measuresText and comparesBytes match functions that give the length of a text, and that compare two texts.
	measuresText  = engine.NewFuncSet(map[string]string{"unicode/utf8": "RuneCountInString"})
	comparesBytes = engine.NewFuncSet(map[string]string{"crypto/subtle": "ConstantTimeCompare", "crypto/hmac bytes": "Equal"})
)

// CheckEmptyCodes reports a code that proves who a person is, but that can be empty on the two sides:
//
//	if user.OTP != req.OTP { return } // "" is equal to ""
//	user.OTP = ""
//	db.Save(&user)
//	token := newToken(user.ID)
//
// The rule needs the code that sets the stored code to an empty text. It is silent if the function possibly refuses an empty
// code, or examines the time at which the code ends.
func CheckEmptyCodes(c *inspect.Checker) {
	cleared := clearedCodes(c)
	if len(cleared) == 0 {
		return
	}
	reported := make(map[*ssa.Function]bool)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		frame := engine.Frame(fn)
		emit := func(sent sentText, stored string, at token.Pos) {
			if reported[frame] || isForTests(c, fn, at) || !entersAccount(frame) || examinesCode(frame, sent) {
				return
			}
			reported[frame] = true
			c.Emit(fn, report.RuleEmptyCode, at, frame.RelString(c.Pass.Pkg),
				"a client can use an account with an empty code",
				stored+" is empty if the person has no code, and "+sent.name()+" can also be empty, so a client can use the account without a code; refuse the request if the code is empty",
				[]report.Evidence{
					{Pos: cleared[plainName(stored)], Label: "the stored code becomes empty here"},
					{Pos: sent.from.Pos(), Label: "the client can send an empty code here"},
					{Pos: at, Label: "the two empty texts are equal here", Kind: report.StepConflict},
				})
		}
		compare := func(a, b ssa.Value, at token.Pos) {
			for _, sides := range [][2]ssa.Value{{a, b}, {b, a}} {
				stored := storedCode(sides[0])
				if sent, ok := sentTextOf(sides[1]); ok && cleared[plainName(stored)].IsValid() {
					emit(sent, stored, at)
				}
			}
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					compare(x.X, x.Y, x.Pos())
				}
			case *ssa.Call:
				if comparesBytes.HasFunc(engine.CalleeOf(&x.Call)) {
					compare(inspect.Unconverted(x.Call.Args[0]), inspect.Unconverted(x.Call.Args[1]), x.Pos())
				}
				eachEqualInSQL(x, func(v ssa.Value, column string) {
					if sent, ok := sentTextOf(v); ok && cleared[plainName(column)].IsValid() {
						emit(sent, column, x.Pos())
					}
				})
			}
			return false
		})
	}
}

// plainName returns name in small letters and without separators, so that a field and its column have the same name.
func plainName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
}

// isCode reports whether name is the name of a code or a token that proves who a person is.
func isCode(name string) bool {
	return (namesCode.Matches(plainName(name)) || namesResetToken.Matches(plainName(name))) && !namesAppCode.Matches(name)
}

// clearedCodes returns the names of the codes that the program sets to an empty text in a database, and the position of this
// statement.
func clearedCodes(c *inspect.Checker) map[string]token.Pos {
	cleared := make(map[string]token.Pos)
	add := func(name string, at token.Pos) {
		if isCode(name) && !cleared[plainName(name)].IsValid() {
			cleared[plainName(name)] = at
		}
	}
	for _, fn := range c.Prog.Funcs {
		if isForTests(c, fn, fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				if addr, ok := x.Addr.(*ssa.FieldAddr); ok && isEmptyText(x.Val) {
					if field, ok := engine.FieldVar(addr); ok && isCode(field.Name()) && savesData(fn) {
						add(field.Name(), x.Pos())
					}
				}
			case *ssa.MapUpdate:
				if column, ok := inspect.StringConst(x.Key); ok && isEmptyText(x.Value) && isCode(column) && isSaved(x.Map, 0) {
					add(column, x.Pos())
				}
			case *ssa.Call:
				callee, args := engine.CalleeOf(&x.Call), argsAfterReceiver(x)
				if setsColumn.HasFunc(callee) && len(args) == 2 && isEmptyText(args[1]) {
					column, _ := inspect.StringConst(inspect.MadeFrom(args[0]))
					add(column, x.Pos())
				}
				if statement, _ := statementOf(x); len(statement) > 0 && strings.EqualFold(statement[0], "UPDATE") {
					for i := 2; i < len(statement) && !strings.EqualFold(statement[i], "WHERE"); i++ {
						if statement[i] == "''" && statement[i-1] == "=" {
							add(statement[i-2], x.Pos())
						}
					}
				}
			}
			return false
		})
	}
	return cleared
}

// savesData reports whether fn calls a function that stores data in a database.
func savesData(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isSaving(call)
	})
}

func isSaving(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && savesRow.Matches(callee.Name())
}

// isSaved reports whether the code stores the columns in the map v in a database. depth is the number of maps in v.
func isSaved(v ssa.Value, depth int) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeInterface, *ssa.ChangeType:
			return isSaved(x.(ssa.Value), depth)
		case *ssa.MapUpdate: // bson.M{"$set": columns}
			key, _ := inspect.StringConst(x.Key)
			return x.Map != v && key == "$set" && depth < 2 && isSaved(x.Map, depth+1)
		case *ssa.Call:
			return isSaving(x)
		case *ssa.Store:
			call := inspect.VariadicCall(x)
			return call != nil && isSaving(call)
		}
		return false
	})
}

func isEmptyText(v ssa.Value) bool {
	text, ok := inspect.StringConst(inspect.MadeFrom(v))
	return ok && text == ""
}

// storedCode returns the name of the field or the variable with a code from a database that v reads, or "".
func storedCode(v ssa.Value) string {
	v = withoutChange(v)
	if field := loadedField(v); field != nil {
		if _, isShared := rowOf(v).(*ssa.Global); isShared {
			return "" // a setting of the program
		}
		return field.Name()
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return ""
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok || !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		boxed, ok := ref.(*ssa.MakeInterface)
		return ok && slices.ContainsFunc(*boxed.Referrers(), func(use ssa.Instruction) bool {
			call := inspect.VariadicCall(use)
			return call != nil && scansRow.HasFunc(engine.CalleeOf(&call.Call))
		})
	}) {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(variable.Comment), "stored")
}

// withoutChange returns the text from which the code makes v without a change of an empty text.
func withoutChange(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.MadeFrom(v))
		call, ok := v.(*ssa.Call)
		if !ok || !keepsEmpty.HasFunc(engine.CalleeOf(&call.Call)) {
			break
		}
		v = call.Call.Args[0]
	}
	return v
}

// A sentText is a text of a request that can be empty. It is a field of a struct, or the result of a call.
type sentText struct {
	field *types.Var // nil for the result of a call
	input *ssa.Alloc // the struct with field
	from  *ssa.Call  // the call that fills the struct, or that gives the text
}

// sentTextOf returns the text of a request that v contains, if a tag does not refuse an empty text.
func sentTextOf(v ssa.Value) (sentText, bool) {
	switch x := withoutChange(v).(type) {
	case *ssa.Call:
		return sentText{from: x}, givesEmptyText.HasFunc(engine.CalleeOf(&x.Call))
	case *ssa.UnOp:
		addr, ok := x.X.(*ssa.FieldAddr)
		if !ok || !inspect.IsString(x.Type()) || !permitsEmpty(addr) {
			return sentText{}, false
		}
		field, input, fill := sentField(x, addr)
		return sentText{field, input, fill}, fill != nil
	}
	return sentText{}, false
}

func (s sentText) name() string {
	if s.field != nil {
		return "the field " + s.field.Name() + " of the request"
	}
	return "the text " + constantKey(s.from) + " of the request"
}

// isIn reports whether v reads the text.
func (s sentText) isIn(v ssa.Value) bool {
	v = withoutChange(v)
	if s.field != nil {
		return loadedField(v) == s.field
	}
	call, ok := v.(*ssa.Call)
	return ok && inspect.CalleeName(call) == inspect.CalleeName(s.from) && constantKey(call) == constantKey(s.from)
}

// permitsEmpty reports whether the tag of the field at addr lets a request leave the field empty.
func permitsEmpty(addr *ssa.FieldAddr) bool {
	object, ok := addr.X.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	tag := reflect.StructTag(object.Tag(addr.Field))
	return !isSetByOther(tag) && !slices.ContainsFunc([]string{"binding", "validate", "valid"}, func(key string) bool {
		options := tag.Get(key)
		return options != "" && !strings.HasPrefix(options, "omit")
	})
}

// entersAccount reports whether fn, or a function literal in it, logs a person in or changes a password.
func entersAccount(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if callee == nil {
				return false
			}
			if callee.Name() == "SetCookie" || sendsFiberCookie.HasFunc(callee) {
				_, removes := sentName(x)
				return !removes
			}
			return namesPasswordChange.Matches(callee.Name()) || namesNewLogin.Matches(callee.Name()) && makesLogin.Matches(callee.Name())
		case *ssa.Store:
			addr, ok := x.Addr.(*ssa.FieldAddr)
			if !ok || isEmptyText(x.Val) {
				return false
			}
			field, ok := engine.FieldVar(addr)
			return ok && strings.HasPrefix(strings.ToLower(field.Name()), "password")
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, entersAccount)
}

// examinesCode reports whether fn, or a function literal in it, possibly refuses an empty code in sent, or a code that is not
// valid now. The text itself or the full struct can also go to a function that examines it.
func examinesCode(fn *ssa.Function, sent sentText) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.BinOp:
			// The code can examine the text of the request, or the stored code.
			isText := func(v ssa.Value) bool { return sent.isIn(v) || isCode(storedCode(v)) }
			return inspect.IsConst(x.Y) && isText(x.X) || inspect.IsConst(x.X) && isText(x.Y)
		case *ssa.UnOp:
			field := loadedField(x)
			return field != nil && (namesLimit.Matches(plainName(field.Name())) || strings.HasSuffix(field.Type().String(), "time.Time"))
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if x == sent.from || inspect.FillsFromRequest(x) || keepsEmpty.HasFunc(callee) || onlyRecords(x) {
				return false
			}
			if callee != nil && namesLimit.Matches(plainName(callee.Name())) && !namesFailure.Matches(callee.Name()) {
				return true
			}
			if statement, _ := statementOf(x); slices.ContainsFunc(statement, func(word string) bool {
				return word == "<" || word == ">" || word == "!" || namesLimit.Matches(plainName(word))
			}) {
				return true
			}
			_, isLen := x.Call.Value.(*ssa.Builtin)
			isLen = isLen || measuresText.HasFunc(callee)
			if getsSQL.HasFunc(callee) || changesSQL.HasFunc(callee) || findsRows.HasFunc(callee) || !isLen && !inspect.CanRefuse(x) {
				return false
			}
			return slices.ContainsFunc(inspect.ArgsOf(&x.Call), func(arg ssa.Value) bool {
				from := inspect.MadeFrom(arg)
				if load, ok := from.(*ssa.UnOp); ok && sent.input != nil && load.X == ssa.Value(sent.input) {
					return true // input.Validate()
				}
				return sent.input != nil && from == ssa.Value(sent.input) || sent.isIn(from)
			})
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return examinesCode(inner, sent) })
}

// statementOf returns the words of the constant SQL statement or condition that call gets, and its arguments.
func statementOf(call *ssa.Call) (words []string, args []ssa.Value) {
	callee := engine.CalleeOf(&call.Call)
	if !getsSQL.HasFunc(callee) && !changesSQL.HasFunc(callee) && !findsRows.HasFunc(callee) {
		return nil, nil
	}
	args = inspect.ArgsOf(&call.Call)
	at := slices.IndexFunc(args, func(arg ssa.Value) bool {
		_, ok := inspect.StringConst(inspect.MadeFrom(arg))
		return ok
	})
	if at < 0 {
		return nil, nil
	}
	text, _ := inspect.StringConst(inspect.MadeFrom(args[at]))
	return sqlWords(text), args[at+1:]
}

// eachEqualInSQL calls visit for each argument of call that the statement compares with a column that has a code:
//
//	db.Where("reset_token = ?", token)
func eachEqualInSQL(call *ssa.Call, visit func(v ssa.Value, column string)) {
	words, args := statementOf(call)
	where := slices.IndexFunc(words, func(word string) bool { return strings.EqualFold(word, "WHERE") })
	if where < 0 {
		if len(words) == 0 || slices.Contains(startsStatement, strings.ToUpper(words[0])) {
			return
		}
		where = 0 // the text is only a condition
	}
	marks := 0 // the number of question marks before a word
	for i, word := range words {
		argument := -1
		if word == "?" {
			argument = marks
			marks++
		} else if number, ok := strings.CutPrefix(word, "$"); ok {
			if n, err := strconv.Atoi(number); err == nil {
				argument = n - 1
			}
		}
		if argument >= 0 && argument < len(args) && i >= where+2 && words[i-1] == "=" && isCode(words[i-2]) {
			visit(args[argument], words[i-2])
		}
	}
}

// changesSQL matches the functions of gorm that get a full SQL statement, or a part of it, and its arguments.
var changesSQL = engine.NewFuncSet(map[string]string{
	"gorm.io/gorm github.com/jinzhu/gorm":             "Expr",
	"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Raw Exec",
})

// rowOf returns the struct whose field v reads. loadedField must know the field.
func rowOf(v ssa.Value) ssa.Value {
	return engine.Origin(engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.UnOp).X.(*ssa.FieldAddr).X)
}

// sqlWords returns the names, the arguments, and the operators of an SQL statement, without literal texts, comments, the
// table before the name of a column, and the types of casts.
func sqlWords(statement string) (words []string) {
	isName := func(c rune) bool { return c == '_' || c == '$' || unicode.IsLetter(c) || unicode.IsDigit(c) }
	after := func(end string) { // continues after the next end
		_, statement, _ = strings.Cut(statement, end)
	}
	for statement != "" {
		size := strings.IndexFunc(statement, func(c rune) bool { return !isName(c) })
		if size < 0 {
			size = len(statement)
		}
		if size > 0 {
			words = append(words, statement[:size])
			statement = statement[size:]
			continue
		}
		first := statement[0]
		switch {
		case strings.HasPrefix(statement, "--"):
			after("\n")
		case strings.HasPrefix(statement, "/*"):
			after("*/")
		case strings.HasPrefix(statement, "::"):
			statement = strings.TrimLeftFunc(statement[2:], isName)
		case first == '\'':
			statement = statement[1:]
			after("'")
			words = append(words, "''")
		case first == '.' && len(words) > 0:
			words = words[:len(words)-1]
			statement = statement[1:]
		default:
			if !strings.ContainsRune(" \t\r\n\"`", rune(first)) {
				words = append(words, statement[:1])
			}
			statement = statement[1:]
		}
	}
	return words
}
