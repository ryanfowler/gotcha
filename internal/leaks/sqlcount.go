package leaks

import (
	"fmt"
	"go/types"
	"slices"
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
		return nil, false
	}
	text, ok := stringConst(call.Call.Args[len(call.Call.Args)-2])
	if !ok {
		return nil, false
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
	if engine.IsNilConst(last) {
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

// sqlStatement has the tokens of one SQL statement without its comments: words in capital letters, "~" for a text
// literal, "x" for a name in quotes, "$1" for a numbered placeholder, namedPlaceholder, and single characters.
type sqlStatement []string

const namedPlaceholder = ":name"

// parseStatement returns the statement of a text. ok is false if the text has more than one statement, or a part that is
// not known, such as the body of a function, a template, or a comment of MySQL. A text of one word is the name of a
// prepared statement of pgx.
func parseStatement(text string) (statement sqlStatement, ok bool) {
	if strings.Contains(text, "%s") || len(strings.Fields(text)) < 2 {
		return nil, false
	}
	for i := 0; i < len(text); {
		afterName := i > 0 && (text[i-1] == ':' || isWordByte(text[i-1]))
		token, size := nextSQLToken(text[i:], afterName)
		if size == 0 {
			return nil, false
		}
		if token != "" {
			statement = append(statement, token)
		}
		i += size
	}
	for len(statement) > 0 && statement[len(statement)-1] == ";" {
		statement = statement[:len(statement)-1]
	}
	return statement, len(statement) > 1 && !slices.Contains(statement, ";")
}

// nextSQLToken returns the first token of text and its length in text. The token is empty for a space or a comment, and
// the length is 0 for a part that is not known. afterName is true if a name or a colon is directly before text.
func nextSQLToken(text string, afterName bool) (token string, size int) {
	word := firstWord(text[1:]) // directly after the first character
	switch ch := text[0]; {
	case isWordByte(ch):
		return strings.ToUpper(text[:1+len(word)]), 1 + len(word)
	case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
		return "", 1
	case strings.HasPrefix(text, "--"):
		line, _, _ := strings.Cut(text, "\n")
		return "", len(line)
	case strings.HasPrefix(text, "/*"):
		return "", sizeUpTo(text, 2, "*/")
	case ch == '\'':
		return "~", sizeOfLiteral(text)
	case ch == '"' || ch == '`':
		return "x", sizeUpTo(text, 1, text[:1])
	case ch == '[': // [order id] is a name, but [1, 2] is a list
		if size := sizeUpTo(text, 1, "]"); size > 2 && madeOf(text[1:size-1], letters+"_ ") {
			return "x", size
		}
	case ch == '#' || ch == '{':
		return "", 0
	case ch == '$' && strings.HasPrefix(text[1+len(word):], "$"): // $body$ ... $body$
		return "", 0
	case ch == '$' && word != "" && isDigit(word[0]):
		number := word[:len(word)-len(strings.TrimLeft(word, digits))]
		return "$" + number, 1 + len(number)
	case ch == '$' && word != "", ch == '?' && word != "" && isDigit(word[0]), (ch == ':' || ch == '@') && word != "" && !afterName:
		return namedPlaceholder, 1 + len(word)
	}
	return text[:1], 1
}

// sizeUpTo returns the length of the start of text up to and with end, which comes after the first characters. It
// returns 0 if text does not contain end there.
func sizeUpTo(text string, first int, end string) int {
	i := strings.Index(text[first:], end)
	if i < 0 {
		return 0
	}
	return first + i + len(end)
}

// sizeOfLiteral returns the length of the text literal at the start of text, or 0 if it has no end. Two quotes, or a
// quote after a backslash, are a part of the literal.
func sizeOfLiteral(text string) int {
	for i := 1; i < len(text); i++ {
		switch {
		case text[i] == '\\':
			i++
		case text[i] != '\'':
		case strings.HasPrefix(text[i+1:], "'"):
			i++
		default:
			return i + 1
		}
	}
	return 0
}

// beforeMark has the tokens after which a question mark is a placeholder. After a value, it is an operator, as in
// tags ? 'name' of PostgreSQL.
var beforeMark = words("( , = < > + * / | % ! - AND BETWEEN BY CASE ELSE FROM GLOB ILIKE IN INTERVAL IS LIKE LIMIT MATCH NOT " +
	"OFFSET OR REGEXP RETURNING SELECT SET THEN TO TOP VALUE VALUES WHEN WHERE")

// placeholders returns the number of arguments that the statement needs.
func (s sqlStatement) placeholders() (n int, ok bool) {
	marks := 0
	ok = true
	for i, token := range s {
		switch {
		case token == namedPlaceholder:
			return 0, false
		case token == "?":
			if i == 0 || !slices.Contains(beforeMark, s[i-1]) {
				ok = false
			}
			marks++
		case token[0] == '$' && len(token) > 1:
			number, err := strconv.Atoi(token[1:])
			if err != nil {
				return 0, false
			}
			n = max(n, number)
		}
	}
	if n > 0 {
		return n, marks == 0
	}
	return marks, ok
}

// insertCounts returns the number of columns that an INSERT statement names, and the number of values in its first row.
func (s sqlStatement) insertCounts() (columns, values int, ok bool) {
	// INSERT OR IGNORE INTO name.name (a, b) VALUES (1, 2)
	into := slices.Index(s, "INTO")
	if !s.startsWith("INSERT") && !s.startsWith("REPLACE") || into < 1 || into > 3 {
		return 0, 0, false
	}
	open := slices.Index(s, "(")
	if open < into+2 || slices.ContainsFunc(s[into+1:open], func(token string) bool { return token != "." && !isWord(token) }) {
		return 0, 0, false
	}
	columns, _, end := s[open+1:].countItems(")")
	if end < 0 {
		return 0, 0, false
	}
	rest := s[open+1+end+1:]
	if !rest.startsWith("VALUES", "(") && !rest.startsWith("VALUE", "(") {
		return 0, 0, false
	}
	values, _, end = rest[2:].countItems(")")
	return columns, values, end >= 0
}

// columns returns the number of columns of the result.
func (s sqlStatement) columns() (n int, ok bool) {
	for i := range s {
		if s[i:].startsWith("DISTINCT", "FROM") {
			return 0, false
		}
	}
	if s.startsWith("SELECT") {
		items, ok := s[1:].skipSelectModifiers()
		if !ok {
			return 0, false
		}
		n, star, end := items.countItems("FROM")
		return n, end > 0 && !star
	}
	at := slices.Index(s, "RETURNING")
	if at < 0 {
		return 0, false
	}
	items := s[at+1:]
	if slices.Contains(items, "RETURNING") || slices.Contains(items, "INTO") {
		return 0, false
	}
	// A closing parenthesis ends a WITH part, whose columns are not those of the result.
	n, star, end := items.countItems(")")
	return n, end < 0 && !star
}

// skipSelectModifiers skips leading SELECT modifiers such as DISTINCT, DISTINCT ON (...),
// ALL, TOP N / TOP (N) [PERCENT] [WITH TIES], and MySQL query hints.
func (s sqlStatement) skipSelectModifiers() (sqlStatement, bool) {
	items := s
	for len(items) > 0 {
		switch items[0] {
		case "ALL", "DISTINCTROW", "HIGH_PRIORITY", "STRAIGHT_JOIN",
			"SQL_SMALL_RESULT", "SQL_BIG_RESULT", "SQL_BUFFER_RESULT",
			"SQL_CACHE", "SQL_NO_CACHE", "SQL_CALC_FOUND_ROWS":
			items = items[1:]
		case "DISTINCT":
			items = items[1:]
			if items.startsWith("ON", "(") {
				rest, ok := items[1:].skipParens()
				if !ok {
					return nil, false
				}
				items = rest
			}
		case "TOP":
			rest, ok := items.skipTop()
			if !ok {
				return items, true
			}
			items = rest
		default:
			return items, true
		}
	}
	return items, true
}

// skipTop skips a SQL Server TOP clause (TOP N, TOP (expr), optional PERCENT / WITH TIES).
// It returns ok=false when TOP appears to be a column name or function call (e.g. SELECT top FROM t).
func (s sqlStatement) skipTop() (sqlStatement, bool) {
	if len(s) < 2 || s[0] != "TOP" {
		return s, false
	}
	var rest sqlStatement
	switch next := s[1]; {
	case next == "(":
		var ok bool
		rest, ok = s[1:].skipParens()
		if !ok || len(rest) == 0 || rest[0] == "FROM" || rest[0] == "," || rest[0] == "AS" {
			return s, false
		}
	case isDigit(next[0]) || next == "?" || next == namedPlaceholder || (len(next) > 1 && next[0] == '$'):
		rest = s[2:]
	default:
		return s, false
	}
	if rest.startsWith("PERCENT") {
		rest = rest[1:]
	}
	if rest.startsWith("WITH", "TIES") {
		rest = rest[2:]
	}
	return rest, true
}

// skipParens skips a parenthesized group starting at s[0] == "(" and returns the remaining tokens.
func (s sqlStatement) skipParens() (sqlStatement, bool) {
	if len(s) == 0 || s[0] != "(" {
		return nil, false
	}
	depth := 0
	for i, token := range s {
		switch token {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return s[i+1:], true
			}
		}
	}
	return nil, false
}

// startsWith reports whether tokens are the first tokens of s.
func (s sqlStatement) startsWith(tokens ...string) bool {
	return len(s) >= len(tokens) && slices.Equal(s[:len(tokens)], tokens)
}

// isWord reports whether token is a name, a keyword, or a number.
func isWord(token string) bool { return isWordByte(token[0]) }

// countItems counts the items of a list, up to the first token last that is not in parentheses. end is the index of this
// token, or -1. star is true if an item stands for more than one column, as in users.*.
func (s sqlStatement) countItems(last string) (n int, star bool, end int) {
	n = 1
	depth := 0
	for i, token := range s {
		if depth == 0 && token == last {
			return n, star, i
		}
		switch token {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ",":
			if depth == 0 {
				n++
			}
		case "*":
			star = star || depth == 0 && (i == 0 || s[i-1] == "," || s[i-1] == ".")
		}
	}
	return n, star, -1
}
