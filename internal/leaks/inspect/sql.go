package inspect

import (
	"slices"
	"strconv"
	"strings"
)

// SQLStatement has the tokens of one SQL statement without its comments: words in capital letters, "~" for a text
// literal, "x" for a name in quotes, "$1" for a numbered placeholder, ":name" for a placeholder with a name, and
// single characters.
type SQLStatement []string

const namedPlaceholder = ":name"

// ParseSQL returns the statement of a text. ok is false if the text has more than one statement, or a part that is
// not known, such as the body of a function, a template, or a comment of MySQL. A text of one word is the name of a
// prepared statement of pgx.
func ParseSQL(text string) (statement SQLStatement, ok bool) {
	if strings.Contains(text, "%s") || len(strings.Fields(text)) < 2 {
		return nil, false
	}
	for i := 0; i < len(text); {
		afterName := i > 0 && (text[i-1] == ':' || IsWordByte(text[i-1]))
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
	word := FirstWord(text[1:]) // directly after the first character
	switch ch := text[0]; {
	case IsWordByte(ch):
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
		if size := sizeUpTo(text, 1, "]"); size > 2 && MadeOf(text[1:size-1], Letters+"_ ") {
			return "x", size
		}
	case ch == '#' || ch == '{':
		return "", 0
	case ch == '$' && strings.HasPrefix(text[1+len(word):], "$"): // $body$ ... $body$
		return "", 0
	case ch == '$' && word != "" && isDigit(word[0]):
		number := word[:len(word)-len(strings.TrimLeft(word, Digits))]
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
var beforeMark = Words("( , = < > + * / | % ! - AND BETWEEN BY CASE ELSE FROM GLOB ILIKE IN INTERVAL IS LIKE LIMIT MATCH NOT " +
	"OFFSET OR REGEXP RETURNING SELECT SET THEN TO TOP VALUE VALUES WHEN WHERE")

// Placeholders returns the number of arguments that the statement needs.
func (s SQLStatement) Placeholders() (n int, ok bool) {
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

// InsertCounts returns the number of columns that an INSERT statement names, and the number of values in its first row.
func (s SQLStatement) InsertCounts() (columns, values int, ok bool) {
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

// Columns returns the number of columns of the result.
func (s SQLStatement) Columns() (n int, ok bool) {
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

// Gives reports whether the result of a SELECT has one of the columns, which are in capital letters. It has all columns
// if the statement selects "*".
func (s SQLStatement) Gives(columns []string) bool {
	if !s.startsWith("SELECT") {
		return false
	}
	items := s[1:]
	_, star, end := items.countItems("FROM")
	if end < 0 {
		return false
	}
	depth := 0
	return star || slices.ContainsFunc(items[:end], func(token string) bool {
		switch token {
		case "(":
			depth++
		case ")":
			depth--
		}
		return depth == 0 && slices.Contains(columns, token)
	})
}

// skipSelectModifiers skips leading SELECT modifiers such as DISTINCT, DISTINCT ON (...),
// ALL, TOP N / TOP (N) [PERCENT] [WITH TIES], and MySQL query hints.
func (s SQLStatement) skipSelectModifiers() (SQLStatement, bool) {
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
func (s SQLStatement) skipTop() (SQLStatement, bool) {
	if len(s) < 2 || s[0] != "TOP" {
		return s, false
	}
	var rest SQLStatement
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
func (s SQLStatement) skipParens() (SQLStatement, bool) {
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
func (s SQLStatement) startsWith(tokens ...string) bool {
	return len(s) >= len(tokens) && slices.Equal(s[:len(tokens)], tokens)
}

// isWord reports whether token is a name, a keyword, or a number.
func isWord(token string) bool { return IsWordByte(token[0]) }

// countItems counts the items of a list, up to the first token last that is not in parentheses. end is the index of this
// token, or -1. star is true if an item stands for more than one column, as in users.*.
func (s SQLStatement) countItems(last string) (n int, star bool, end int) {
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

// noWrite matches the first words of the SQL statements that do not change data.
var noWrite = NameWords{Is: Words("select pragma set analyze vacuum show lock notify explain")}

// IsReadSQL reports whether an SQL statement does not change data.
func IsReadSQL(statement string) bool {
	first := FirstWord(strings.TrimSpace(statement))
	if !strings.EqualFold(first, "with") {
		return noWrite.Matches(first)
	}
	// The statement comes after the parts in parentheses: WITH a AS (...), b AS (...) SELECT ...
	statement, _, _ = strings.Cut(statement, ";")
	if tokens, ok := ParseSQL(statement); ok {
		depth := 0
		for i, token := range tokens {
			switch token {
			case "(":
				depth++
			case ")":
				depth--
			case "INSERT", "UPDATE", "DELETE", "MERGE":
				if depth == 0 || i > 0 && tokens[i-1] == "(" {
					return false
				}
			case "SELECT":
				if depth == 0 {
					return true
				}
			}
		}
		return false
	}
	_, rest, ok := strings.Cut(statement, ")")
	for ; ok; _, rest, ok = strings.Cut(rest, ")") {
		if strings.EqualFold(FirstWord(strings.TrimSpace(rest)), "select") {
			return true
		}
	}
	return false
}
