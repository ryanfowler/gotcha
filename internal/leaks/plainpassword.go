package leaks

import (
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// passwordColumns has the usual names of a column with a password, in the form of a token of an sqlStatement.
var passwordColumns = words("PASSWORD PASSWD PASS USER_PASSWORD USER_PASSWD USER_PASS USERPASSWORD USERPASS U_PASSWORD UPASS")

// checkPlainPasswords reports the queries that compare the stored password with the password of a request:
//
//	db.Where("name = ? AND password = ?", body.Name, body.Password).First(&user)
//
// The query finds the row only if the database contains the password itself.
func (c *checker) checkPlainPasswords() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		statement := sqlOf(call, name)
		if statement == nil {
			return
		}
		text, ok := stringConst(engine.Origin(statement))
		if !ok || !readsRowsOf(name, text) {
			return
		}
		password := passwordParameter(call, statement, text)
		if password == nil {
			return
		}
		source := sqlFlow.given(engine.Origin(password))
		if source == nil || changesPassword(source) {
			return
		}
		c.emit(fn, report.RulePlainPassword, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"the database contains the passwords without a hash",
			"the query compares the stored password with "+requestTextName(source)+", so the database contains the password itself; store a hash from bcrypt.GenerateFromPassword",
			[]report.Evidence{
				{Pos: source.Pos(), Label: "the password comes from the request here"},
				{Pos: call.Pos(), Label: "the query compares it with the stored password", Kind: report.StepConflict},
			})
	})
}

// readsRowsOf reports whether the method with this name uses the text as a condition to find rows.
func readsRowsOf(name, text string) bool {
	return addsCondition.has(name) || strings.HasSuffix(name, ".DB).Where") ||
		isReadStatement(text)
}

// passwordParameter returns the argument of call for the parameter that the statement compares with a password. A function
// such as MD5(?) is not such a parameter.
func passwordParameter(call *ssa.Call, statement ssa.Value, text string) ssa.Value {
	tokens, ok := parseStatement(strings.NewReplacer("`", "", `"`, "").Replace(text)) // also names in quotes
	if !ok {
		return nil
	}
	index := passwordPlaceholder(tokens)
	if index < 0 {
		return nil
	}
	args := argsOf(&call.Call)
	for i, arg := range args {
		if arg == statement && i+1+index < len(args) {
			return args[i+1+index]
		}
	}
	return nil
}

// passwordPlaceholder returns the index of the parameter that the statement compares with a password, or -1.
func passwordPlaceholder(s sqlStatement) int {
	for i := range len(s) - 2 {
		if !slices.Contains(passwordColumns, s[i]) || s[i+1] != "=" {
			continue
		}
		switch mark := s[i+2]; {
		case mark == "?":
			before := 0
			for _, token := range s[:i] {
				if token == "?" {
					before++
				}
			}
			return before
		case mark[0] == '$' && len(mark) > 1:
			if n, err := strconv.Atoi(mark[1:]); err == nil {
				return n - 1
			}
		}
	}
	return -1
}

// changesPassword reports whether source is a field that the code possibly changes before the query, for example to a hash.
func changesPassword(source ssa.Value) bool {
	field, ok := requestFieldOf(source)
	return ok && anyInstr(field.read.Parent(), func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && field.isAt(store.Addr) && canFollow(store, field.read)
	})
}
