package leaks

import (
	"fmt"
	"go/types"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// runsSQL matches the functions that get a statement, and then one argument for each placeholder of the statement.
	runsSQL = newFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) " +
			"(*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Conn) (*github.com/jackc/pgx/v4.Conn) " +
			"(github.com/jackc/pgx/v4.Tx) (*github.com/jackc/pgx/v4/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v4/pgxpool.Conn) (*github.com/jackc/pgx/v4/pgxpool.Tx) " +
			"(*github.com/jackc/pgx/v5.Conn) (github.com/jackc/pgx/v5.Tx) (*github.com/jackc/pgx/v5/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v5/pgxpool.Conn) (*github.com/jackc/pgx/v5/pgxpool.Tx)": "Exec ExecContext Query QueryContext QueryRow QueryRowContext Queryx QueryxContext QueryRowx " +
			"QueryRowxContext",
	})
	// scansColumns matches the methods that get one argument for each column of the result.
	scansColumns = newFuncSet(map[string]string{
		"(*database/sql.Row) (*database/sql.Rows) (github.com/jackc/pgx/v4.Row) (github.com/jackc/pgx/v4.Rows) " +
			"(github.com/jackc/pgx/v5.Row) (github.com/jackc/pgx/v5.Rows)": "Scan",
	})
)

// checkSQLCounts reports the SQL statements for which a number of values is wrong, so that the call always fails:
//
//	db.Exec("INSERT INTO users (name, age) VALUES (?, ?)", name) // no value for the second placeholder
//	db.QueryRow("SELECT name, age FROM users").Scan(&name)       // no variable for the second column
func (c *checker) checkSQLCounts() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if statement, ok := statementOf(call, name); ok {
			c.checkStatementCounts(fn, call, statement)
		} else if scansColumns.has(name) {
			c.checkColumnCount(fn, call)
		}
	})
}

// statementOf returns the constant statement that call runs. name is the full name of its callee.
func statementOf(call *ssa.Call, name string) (sqlStatement, bool) {
	if !runsSQL.has(name) {
		return "", false
	}
	text, ok := stringConst(call.Call.Args[len(call.Call.Args)-2])
	if !ok {
		return "", false
	}
	return parseStatement(text)
}

func (c *checker) checkStatementCounts(fn *ssa.Function, call *ssa.Call, statement sqlStatement) {
	if columns, values, ok := statement.insertCounts(); ok && columns != values {
		c.reportSQLCount(fn, call, "an INSERT statement has a wrong number of values",
			fmt.Sprintf("the statement names %s, but it gives %s, so the database always refuses it", counted(columns, "column"), counted(values, "value")))
		return
	}
	want, ok := statement.placeholders()
	if !ok {
		return
	}
	args, ok := variadicArgs(&call.Call)
	if !ok || len(args) == want || hasNamedValue(args) {
		return
	}
	effect := "it always fails"
	if len(args) > want {
		effect = "it fails, or ignores a value; a placeholder between quotes is only text"
	}
	c.reportSQLCount(fn, call, "an SQL statement gets a wrong number of arguments",
		fmt.Sprintf("the statement needs %s, but the call gives %s, so %s", counted(want, "argument"), counted(len(args), "argument"), effect))
}

func (c *checker) checkColumnCount(fn *ssa.Function, scan *ssa.Call) {
	args, ok := variadicArgs(&scan.Call)
	if !ok {
		return
	}
	_, on := methodCall(&scan.Call)
	result := engine.Origin(on)
	if x, ok := result.(*ssa.Extract); ok {
		result = x.Tuple
	}
	query, ok := result.(*ssa.Call)
	if !ok || calleeOf(&query.Call) == nil {
		return
	}
	statement, ok := statementOf(query, c.fullName(calleeOf(&query.Call)))
	if !ok {
		return
	}
	if columns, ok := statement.columns(); ok && columns != len(args) && !scansRow(args) {
		c.reportSQLCount(fn, scan, "a Scan gets a wrong number of variables",
			fmt.Sprintf("the statement at %s gives %s, but Scan gets %s, so it always fails", c.at(query.Pos()), counted(columns, "column"), counted(len(args), "variable")))
	}
}

func (c *checker) reportSQLCount(fn *ssa.Function, call *ssa.Call, title, why string) {
	c.emit(fn, report.RuleSQLCount, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg), title, why,
		[]report.Evidence{{Pos: call.Pos(), Label: "the numbers are different in this call", Kind: report.StepConflict}})
}

func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// variadicArgs returns the arguments for the variadic parameter of call. ok is false if their number is not known.
func variadicArgs(call *ssa.CallCommon) (args []ssa.Value, ok bool) {
	last := call.Args[len(call.Args)-1]
	if isNilConst(last) {
		return nil, true
	}
	slice, ok := last.(*ssa.Slice)
	if !ok {
		return nil, false
	}
	args = elementsOf(slice)
	return args, args != nil
}

// hasNamedValue reports whether an argument is not the value of one placeholder, such as sql.Named or an option of pgx.
func hasNamedValue(args []ssa.Value) bool {
	for _, arg := range args {
		if name := typeName(madeFrom(arg).Type()); name == "database/sql.NamedArg" || strings.HasPrefix(name, "github.com/jackc/pgx/") {
			return true
		}
	}
	return false
}

// scansRow reports whether the only argument can take all the columns, as pgx.RowScanner does.
func scansRow(args []ssa.Value) bool {
	return len(args) == 1 && types.NewMethodSet(madeFrom(args[0]).Type()).Lookup(nil, "ScanRow") != nil
}

// sqlStatement is one SQL statement without its comments. It has "~" for a text literal, and "x" for a name in quotes.
type sqlStatement string

var (
	sqlLiteral = regexp.MustCompile("(?s)--[^\n]*|/\\*.*?\\*/|'(?:[^'\\\\]|''|\\\\.)*'|\"[^\"]*\"|`[^`]*`|\\[[A-Za-z_ ]+\\]")
	numbered   = regexp.MustCompile(`\$(\d+)`)
	named      = regexp.MustCompile(`(^|[^:\w])[:@]\w|\$[A-Za-z_]|\?\d`)
	// mark matches a question mark that is a placeholder. After a value, it is an operator, as in tags ? 'name' of
	// PostgreSQL.
	mark          = regexp.MustCompile(`(?i)([(,=<>+*/|%!-]|\b(and|between|by|case|else|from|glob|ilike|in|interval|is|like|limit|match|not|offset|or|regexp|returning|select|set|then|to|top|values?|when|where))\s*\?`)
	insertStart   = regexp.MustCompile(`(?i)^\s*(?:INSERT|REPLACE)(?:\s+(?:OR\s+\w+|IGNORE))?\s+INTO\s+[\w.]+\s*\(([^()]*)\)\s*VALUES?\s*\(`)
	selectStart   = regexp.MustCompile(`(?i)^\s*SELECT\s+(?:DISTINCT\s+|ALL\s+)?`)
	returning     = regexp.MustCompile(`(?i)\sRETURNING\s+`)
	bodyQuote     = regexp.MustCompile(`\$\w*\$`)
	distinctFrom  = regexp.MustCompile(`(?i)\bDISTINCT\s+FROM\b`)
	intoVariables = regexp.MustCompile(`(?is)\sRETURNING\s.*\sINTO\s`)
	wordFrom      = regexp.MustCompile(`(?i)^\sFROM\b`)
)

// parseStatement returns the statement of a text. ok is false if the text has more than one statement, or a part that is
// not known, such as the body of a function, a template, or a comment of MySQL. A text of one word is the name of a
// prepared statement of pgx.
func parseStatement(text string) (statement sqlStatement, ok bool) {
	if bodyQuote.MatchString(text) || strings.Contains(text, "%s") {
		return "", false
	}
	text = sqlLiteral.ReplaceAllStringFunc(text, func(part string) string {
		if strings.HasPrefix(part, "--") || strings.HasPrefix(part, "/*") {
			return " "
		}
		if part[0] == '\'' {
			return "~"
		}
		return "x"
	})
	text = strings.TrimRight(text, "; \t\r\n")
	return sqlStatement(text), !strings.ContainsAny(text, ";'\"`#{") && len(strings.Fields(text)) > 1
}

// placeholders returns the number of arguments that the statement needs.
func (s sqlStatement) placeholders() (n int, ok bool) {
	text := string(s)
	if named.MatchString(text) {
		return 0, false
	}
	for _, m := range numbered.FindAllStringSubmatch(text, -1) {
		i, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false
		}
		n = max(n, i)
	}
	marks := strings.Count(text, "?")
	if n > 0 {
		return n, marks == 0
	}
	return marks, len(mark.FindAllString(text, -1)) == marks
}

// insertCounts returns the number of columns that an INSERT statement names, and the number of values in its first row.
func (s sqlStatement) insertCounts() (columns, values int, ok bool) {
	m := insertStart.FindStringSubmatchIndex(string(s))
	if m == nil {
		return 0, 0, false
	}
	values, _, ok = countItems(string(s[m[1]:]), func(rest string) bool { return rest[0] == ')' })
	return strings.Count(string(s[m[2]:m[3]]), ",") + 1, values, ok
}

// columns returns the number of columns of the result.
func (s sqlStatement) columns() (n int, ok bool) {
	text := string(s)
	if distinctFrom.MatchString(text) || intoVariables.MatchString(text) {
		return 0, false
	}
	if start := selectStart.FindString(text); start != "" {
		n, star, ok := countItems(text[len(start):], wordFrom.MatchString)
		return n, ok && !star
	}
	if at := returning.FindAllStringIndex(text, -1); len(at) == 1 {
		// A closing parenthesis ends a WITH part, whose columns are not those of the result.
		n, star, inner := countItems(text[at[0][1]:], func(rest string) bool { return rest[0] == ')' })
		return n, !star && !inner
	}
	return 0, false
}

// countItems counts the items of a list, up to the position at which ends is true. star is true if an item stands for more
// than one column, as in users.*. ok is false if the list has no end.
func countItems(text string, ends func(rest string) bool) (n int, star, ok bool) {
	n = 1
	depth := 0
	item := true // the text before i is the start of an item, or a name with a point
	for i := range len(text) {
		if depth == 0 && ends(text[i:]) {
			return n, star, true
		}
		switch ch := text[i]; ch {
		case '(', '[':
			depth++
			item = false
		case ')', ']':
			depth--
			item = false
		case ',':
			if depth == 0 {
				n++
				item = true
			}
		case '*':
			star = star || depth == 0 && item
		case ' ', '\t', '\n', '\r':
		case '.':
			item = true
		default:
			item = false
		}
	}
	return n, star, false
}
