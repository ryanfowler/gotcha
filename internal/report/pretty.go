package report

import (
	"bytes"
	"cmp"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// PrettyOptions tune the output of WritePretty.
type PrettyOptions struct {
	// Dir is the directory that the shown paths are relative to.
	Dir string
	// Color adds ANSI colors.
	Color bool
	// Hyperlinks wraps file locations in OSC 8 terminal hyperlinks.
	Hyperlinks bool
	// Width is the number of columns of the terminal. The output
	// wraps its paragraphs and cuts the source lines to fit. For the
	// value 0, the output assumes 80 columns.
	Width int
	// NoSource omits the source lines. Set it if the files changed
	// after the analysis: the positions of the findings are then wrong.
	NoSource bool
	// Packages is the number of analyzed packages, and Elapsed is the
	// time that the analysis took. The summary omits a zero value.
	Packages int
	Elapsed  time.Duration
	// Accepted is the number of findings that the baseline accepts.
	// Filtered is the number of findings outside the selected files.
	// The report does not contain these findings; the summary counts
	// them.
	// Unsure is the number of findings below the selected confidence.
	// Unsupported is the number of findings without evidence from the program.
	// HarmlessInTests is the number of findings in tests that usually have no effect there.
	// The first three tell how many more findings the report would have without the filter.
	Accepted        int
	Filtered        int
	Unsure          int
	Unsupported     int
	HarmlessInTests int
}

// Layout of the pretty output.
const (
	prettyMinWidth = 40  // paragraphs are not narrower than this
	prettyDefWidth = 80  // width of the paragraphs on an unknown terminal
	prettyMaxWidth = 100 // paragraphs are not wider than this: long lines are hard to read
	prettyCut      = 120 // a source line is cut at this column on an unknown terminal
	prettyTab      = 4   // a tab in a source line goes to the next multiple
)

// WritePretty writes the findings for a person who reads them on a
// terminal. Each finding shows its impact, the source lines of its evidence
// steps, and how to correct the code. A summary ends the output; it is also
// there if there are no findings.
//
// The findings have the order of WriteText in reverse, so the most important
// ones are at the end. Findings with equal priority keep the order of the report.
//
// The format can change between versions. A program must read the
// output of WriteText, WriteJSON, or WriteSARIF.
func (r *Report) WritePretty(w io.Writer, o PrettyOptions) error {
	p := &pretty{
		opts:      o,
		paint:     tty.Painter(o.Color),
		width:     prettyDefWidth,
		sources:   make(sourceColumns),
		explained: make(map[string]bool),
	}
	if o.Width > 0 {
		p.width = min(max(o.Width, prettyMinWidth), prettyMaxWidth)
	}
	for i, f := range importantLast(r.Findings) {
		// A finding has empty lines in it, so one line does not separate two.
		if i > 0 {
			p.buf.WriteByte('\n')
		}
		p.finding(f)
		p.buf.WriteByte('\n')
	}
	p.summary(r)
	_, err := w.Write(p.buf.Bytes())
	return err
}

// importantLast returns the findings with the most important ones at the end,
// because the end of the output is the part that a terminal shows. Equal
// findings keep their order.
func importantLast(findings []Finding) []Finding {
	return slices.SortedStableFunc(slices.Values(findings), func(a, b Finding) int { return comparePriority(b, a) })
}

// pretty is the state of one WritePretty call.
type pretty struct {
	opts      PrettyOptions
	paint     tty.Painter
	width     int // paragraphs wrap at this column
	buf       bytes.Buffer
	sources   sourceColumns
	explained map[string]bool // the notes that are already shown, with their rules
}

// wrap splits text into lines of at most width columns. The text can contain
// parts of the source, so wrap makes it safe for a terminal.
func (p *pretty) wrap(text string, width int) []string {
	return tty.Wrap(tty.Printable(text), width)
}

// firstTime reports whether the output did not show a note before. The name
// of the note is "why" or "fix".
func (p *pretty) firstTime(rule, name, text string) bool {
	key := rule + "\n" + name + "\n" + text
	seen := p.explained[key]
	p.explained[key] = true
	return !seen
}

// severityStyle returns the color of a severity.
func severityStyle(severity string) tty.Style {
	if severity == SeverityError {
		return tty.Red
	}
	return tty.Yellow
}

// finding writes one finding: the headline, the title, the position, the
// source lines of the evidence steps, and the notes.
func (p *pretty) finding(f Finding) {
	p.headline(f)
	for _, line := range p.wrap(cmp.Or(f.Title, f.Message), p.width-2) {
		p.buf.WriteString("  " + p.paint.Paint(tty.Bold, line) + "\n")
	}
	at := p.scopeAt(f.File, f.Line)
	p.heading(fmt.Sprintf("%s:%d:%d", RelPath(f.File, p.opts.Dir), f.Line, f.Column), at)
	p.buf.WriteByte('\n')
	marks := p.marks(f)
	digits := 2
	for _, m := range marks {
		digits = max(digits, len(fmt.Sprint(m.step.Line)))
	}
	for i, e := range p.excerpts(marks, digits) {
		if i > 0 {
			p.buf.WriteByte('\n')
		}
		switch {
		case e.scope != at || i > 0 && at.function == "":
			p.heading(fmt.Sprintf("%s:%d", RelPath(e.scope.file, p.opts.Dir), e.first), e.scope)
		case i > 0:
			// The finding starts with the path of this function.
			p.buf.WriteString("  " + p.paint.Paint(tty.Dim, "in "+at.function) + "\n")
		}
		p.excerpt(e, digits, severityStyle(f.Severity))
	}
	p.notes(f)
}

// headline writes the severity, the rule, and the impact of a finding. The
// severity and the rule start in the same columns for each finding, so the
// reader can find them quickly. Only this line starts in the first column.
func (p *pretty) headline(f Finding) {
	const column = len(SeverityWarning) + 2 // the start of the rule
	p.buf.WriteString(p.paint.Paint(severityStyle(f.Severity), f.Severity))
	p.buf.WriteString(strings.Repeat(" ", max(column-len(f.Severity), 1)))
	p.buf.WriteString(p.paint.Paint(tty.Cyan, f.Rule))
	if f.Confidence == "" {
		p.buf.WriteByte('\n')
		return
	}
	style := tty.Dim
	if f.Confidence == ConfidenceProven {
		style = tty.Bold
	}
	impact := f.Confidence + " · " + f.effect()
	if column+len(f.Rule)+3+tty.Columns(impact) <= p.lineWidth() {
		p.buf.WriteString(p.paint.Paint(tty.Dim, " · "))
	} else {
		p.buf.WriteString("\n" + strings.Repeat(" ", column))
	}
	for i, line := range p.wrap(impact, p.width-column) {
		if i > 0 {
			p.buf.WriteString(strings.Repeat(" ", column))
		} else if rest, ok := strings.CutPrefix(line, f.Confidence); ok {
			p.buf.WriteString(p.paint.Paint(style, f.Confidence))
			line = rest
		}
		p.buf.WriteString(p.paint.Paint(tty.Dim, line) + "\n")
	}
}

// heading writes a position in the file of a scope, and the function of
// the scope.
func (p *pretty) heading(position string, s scope) {
	position = tty.Printable(position)
	shown := position
	if p.opts.Hyperlinks {
		shown = tty.Painter(true).Link(tty.FileURL(s.file), position)
	}
	p.buf.WriteString("  " + shown)
	if s.function != "" {
		in := "in " + s.function
		sep := " "
		if 3+tty.Columns(position)+tty.Columns(in) > p.lineWidth() {
			sep = "\n  "
		}
		p.buf.WriteString(sep + p.paint.Paint(tty.Dim, in))
	}
	p.buf.WriteByte('\n')
}

// lineWidth is the number of columns for code. Code can use the complete
// terminal, but paragraphs cannot.
func (p *pretty) lineWidth() int {
	return max(p.opts.Width, p.width)
}

// notes writes what a finding means and how to correct the code.
func (p *pretty) notes(f Finding) {
	type note struct {
		style tty.Style
		name  string
		text  string
		lines []string // lines below the text, shown as they are
	}
	var notes []note
	// Many findings of a rule have the same trigger and the same general fix.
	// The first one shows them.
	if f.Trigger != "" && p.firstTime(f.Rule, "why", f.Trigger) {
		notes = append(notes, note{style: tty.Bold, name: "why", text: f.Trigger})
	}
	if len(f.Assumptions) > 0 {
		notes = append(notes, note{style: tty.Yellow, name: "if", text: strings.Join(f.Assumptions, " ")})
	}
	if f.Gap != nil {
		notes = append(notes, note{style: tty.Dim, name: "gap", text: f.Gap.Detail})
	}
	if len(f.Fixes) > 0 {
		fix := note{style: tty.Green, name: "fix", text: f.Fixes[0].Message + `; run "gotcha --fix" to apply it`}
		if !p.opts.NoSource {
			fix.lines = p.diff(f.Fixes[0])
		}
		notes = append(notes, fix)
	} else if info, ok := LookupRule(f.Rule); ok && p.firstTime(f.Rule, "fix", info.Fix) {
		notes = append(notes, note{style: tty.Green, name: "fix", text: info.Fix})
	}
	if len(notes) > 0 {
		p.buf.WriteByte('\n')
	}
	const indent = "       " // the texts start in one column
	for _, n := range notes {
		lead := "  " + p.paint.Paint(n.style, n.name) + strings.Repeat(" ", len(indent)-2-len(n.name))
		for _, line := range p.wrap(n.text, p.width-len(indent)) {
			p.buf.WriteString(lead + line + "\n")
			lead = indent
		}
		for _, line := range n.lines {
			p.buf.WriteString(indent + line + "\n")
		}
	}
}

// mark is one evidence step that the output shows at a source position.
type mark struct {
	step     EvidenceStep
	number   int      // number of the step in the chain; 0 for no number
	conflict bool     // the step is part of the defect, not context
	details  []string // more about the step, shown below its label
}

// text returns the label of a mark with its number.
func (m mark) text() string {
	if m.number > 0 {
		return fmt.Sprintf("%d %s", m.number, m.step.Label)
	}
	return m.step.Label
}

// style returns the color of a mark in a finding with the given color.
func (m mark) style(severity tty.Style) tty.Style {
	if m.conflict {
		return severity
	}
	return tty.Blue
}

// marks returns the evidence steps of a finding that the output shows
// at a source position. A chain of call steps has no marks: it becomes a
// detail of the step that the calls lead to. A finding whose evidence does
// not include its own position gets a last mark there, so that the user
// always sees that position.
func (p *pretty) marks(f Finding) []mark {
	atFinding := func(m mark) bool {
		return m.step.File == f.File && m.step.Line == f.Line && m.step.Column == f.Column
	}
	var marks []mark
	var calls []string
	add := func(m mark) {
		if len(calls) > 0 {
			m.details = []string{"↳ through " + strings.Join(calls, " → ")}
			calls = nil
		}
		marks = append(marks, m)
	}
	for _, step := range f.Evidence {
		if step.Kind == StepCall {
			calls = append(calls, p.callee(f, step))
			continue
		}
		m := mark{step: step}
		m.conflict = step.Kind == StepConflict || atFinding(m)
		add(m)
	}
	marks = p.collapse(f, marks, atFinding)
	if len(marks) > 1 {
		for i := range marks {
			marks[i].number = i + 1
		}
	}
	if !slices.ContainsFunc(marks, atFinding) {
		label := ""
		if len(marks) > 0 {
			label = "reported here"
		}
		add(mark{step: EvidenceStep{File: f.File, Line: f.Line, Column: f.Column, Label: label}, conflict: true})
	}
	return marks
}

// collapse replaces each long sequence of marks with the same label by one of
// them, which names the lines of the other ones. It keeps the mark at the
// position of the finding. Two marks with the same label stay: they can be
// the two halves of a defect, such as two calls of Lock.
func (p *pretty) collapse(f Finding, marks []mark, atFinding func(mark) bool) []mark {
	const least = 3
	var out []mark
	for start := 0; start < len(marks); {
		end := start + 1
		for end < len(marks) && marks[end].step.Label == marks[start].step.Label &&
			marks[end].conflict == marks[start].conflict {
			end++
		}
		same := marks[start:end]
		start = end
		if len(same) < least || slices.ContainsFunc(same, func(m mark) bool { return len(m.details) > 0 }) {
			out = append(out, same...)
			continue
		}
		kept := max(slices.IndexFunc(same, atFinding), 0)
		var others []string
		for i, m := range same {
			if i != kept {
				others = append(others, p.where(f, m.step))
			}
		}
		m := same[kept]
		m.details = []string{fmt.Sprintf("+ %d more: %s", len(others), strings.Join(others, ", "))}
		out = append(out, m)
	}
	return out
}

// where names the line of a step. It omits the file of the finding.
func (p *pretty) where(f Finding, step EvidenceStep) string {
	if step.File != f.File {
		return fmt.Sprintf("%s:%d", RelPath(step.File, p.opts.Dir), step.Line)
	}
	return fmt.Sprintf("line %d", step.Line)
}

// callee describes a call step for the details of a mark, as
// "flush (line 21)". The position of a call step is the parenthesis
// after the function; the name comes from the source line. Without the
// source, the text is the position only.
func (p *pretty) callee(f Finding, step EvidenceStep) string {
	where := p.where(f, step)
	raw, ok := p.sources.line(step.File, step.Line)
	if !ok || p.opts.NoSource {
		return "the call at " + where
	}
	text := []rune(raw[:min(max(step.Column-1, 0), len(raw))])
	start := operandStart(text, len(text))
	if start == len(text) {
		return "the call at " + where
	}
	return fmt.Sprintf("%s (%s)", string(text[start:]), where)
}

// scope is a function declaration, or the code of a file that is not in a
// function.
type scope struct {
	file     string
	function string // the name, as "Sum" or "Store.Peek", or ""
	line     int    // the line of the declaration, or 0
}

// declaredFunc returns the name of the function that a line declares, as
// "Sum" or "Store.Peek", or "". gofmt formatted the line.
func declaredFunc(line string) string {
	rest, ok := strings.CutPrefix(line, "func ")
	if !ok {
		return ""
	}
	params, isMethod := strings.CutPrefix(rest, "(")
	if !isMethod {
		return firstIdent(rest)
	}
	receiver, rest, _ := strings.Cut(params, ")")
	// The receiver can have no name, as in (*Store) or (Pair[K, V]).
	if name, typ, ok := strings.Cut(receiver, " "); ok && firstIdent(name) == name {
		receiver = typ
	}
	owner, name := firstIdent(strings.TrimLeft(receiver, "* ")), firstIdent(strings.TrimPrefix(rest, " "))
	if owner == "" || name == "" {
		return ""
	}
	return owner + "." + name
}

// firstIdent returns the identifier at the start of text, or "".
func firstIdent(text string) string {
	if end := strings.IndexFunc(text, func(r rune) bool { return !isIdent(r) }); end >= 0 {
		return text[:end]
	}
	return text
}

// scopeAt returns the scope of a line. Without the source, it is the file.
func (p *pretty) scopeAt(file string, line int) scope {
	none := scope{file: file}
	if p.opts.NoSource {
		return none
	}
	for at := line; at >= 1; at-- {
		text, ok := p.sources.line(file, at)
		if !ok {
			return none
		}
		// A brace in the first column ends the declaration above, and so
		// does the brace at the end of a function of one line.
		if at < line {
			code, _, _ := strings.Cut(text, " //")
			oneLine := strings.HasPrefix(code, "func ") && strings.HasSuffix(strings.TrimSpace(code), "}")
			if oneLine || strings.HasPrefix(code, "}") {
				return none
			}
		}
		if name := declaredFunc(text); name != "" {
			return scope{file: file, function: name, line: at}
		}
	}
	return none
}

// excerpt is the part of one scope that a finding shows.
type excerpt struct {
	scope scope
	first int           // the line of its first event
	lines []excerptLine // in the order of the file
	loose []mark        // the marks whose source line is not available
}

// excerptLine is one source line of an excerpt and the marks on it.
type excerptLine struct {
	number int
	text   []rune // the line with spaces for tabs, without the shared indentation
	marks  []placedMark
}

// placedMark is a mark and its expression in the text of a line.
type placedMark struct {
	mark
	start, end int
}

// excerpts returns the source lines that a finding shows, with digits
// columns for the line numbers. Each scope has one excerpt, and the excerpts
// are in the order of their first events. The lines of an excerpt are in the
// order of the file: the reader sees the code as it is written, and the
// numbers of the marks give the order of the events.
//
// An excerpt has only the lines with marks, and the few lines that these
// need: see opener.
func (p *pretty) excerpts(marks []mark, digits int) []excerpt {
	var out []excerpt
	for _, m := range marks {
		s := p.scopeAt(m.step.File, m.step.Line)
		i := slices.IndexFunc(out, func(e excerpt) bool { return e.scope == s })
		if i < 0 {
			i = len(out)
			out = append(out, excerpt{scope: s, first: m.step.Line})
		}
		e := &out[i]
		raw, ok := p.sources.line(m.step.File, m.step.Line)
		if !ok || p.opts.NoSource {
			e.loose = append(e.loose, m)
			continue
		}
		line := e.line(p, m.step.Line)
		start, end := expression(line.text, utf8.RuneCountInString(expandTabs(raw[:min(max(m.step.Column-1, 0), len(raw))])))
		line.marks = append(line.marks, placedMark{mark: m, start: start, end: end})
		if number := p.opener(m.step.File, m.step.Line); number > 0 {
			e.line(p, number)
		}
	}

	limit := prettyCut
	if p.opts.Width > 0 {
		limit = p.lineWidth()
	}
	limit -= prefixWidth(digits)
	for i := range out {
		e := &out[i]
		// The sign for a gap is not shorter than a gap of one line.
		for _, line := range slices.Clone(e.lines) {
			if e.has(line.number+2) && !e.has(line.number+1) {
				e.line(p, line.number+1)
			}
		}
		slices.SortFunc(e.lines, func(a, b excerptLine) int { return cmp.Compare(a.number, b.number) })
		shared := -1
		for _, line := range e.lines {
			if n := leadingSpaces(line.text); len(line.text) > 0 && (shared < 0 || n < shared) {
				shared = n
			}
		}
		for j := range e.lines {
			e.lines[j].dropLeft(max(shared, 0))
			e.lines[j].fit(limit)
		}
	}
	return out
}

func (e *excerpt) has(number int) bool {
	return slices.ContainsFunc(e.lines, func(l excerptLine) bool { return l.number == number })
}

// line returns the line of an excerpt with the given number. It adds the line
// if necessary. The pointer is valid until the next call.
func (e *excerpt) line(p *pretty, number int) *excerptLine {
	i := slices.IndexFunc(e.lines, func(l excerptLine) bool { return l.number == number })
	if i < 0 {
		i = len(e.lines)
		raw, _ := p.sources.line(e.scope.file, number)
		e.lines = append(e.lines, excerptLine{number: number, text: []rune(displayLine(raw))})
	}
	return &e.lines[i]
}

// opener returns the number of the line that starts the block of a line, or 0.
// Only a line that tells nothing alone has an opener: a statement such as
// return, whose condition is the important part, or a closing brace. The
// declaration of a function is not an opener, because the heading names it.
func (p *pretty) opener(file string, number int) int {
	text, _ := p.sources.line(file, number)
	trimmed := strings.TrimSpace(text)
	closes := trimmed != "" && strings.Trim(trimmed, "})];,") == ""
	word, _, _ := strings.Cut(trimmed, " ")
	if !closes && !slices.Contains([]string{"return", "break", "continue", "goto"}, word) {
		return 0
	}
	indentation := func(s string) int { return leadingSpaces([]rune(expandTabs(s))) }
	indent := indentation(text)
	for at := number - 1; at >= 1; at-- {
		above, _ := p.sources.line(file, at)
		n := indentation(above)
		if strings.TrimSpace(above) == "" || n > indent || n == indent && !closes {
			continue
		}
		if n == 0 {
			return 0
		}
		return at
	}
	return 0
}

// dropLeft removes the first n characters of a line.
func (l *excerptLine) dropLeft(n int) {
	l.text = l.text[min(n, len(l.text)):]
	for i := range l.marks {
		m := &l.marks[i]
		m.start = max(m.start-n, 0)
		m.end = max(m.end-n, m.start+1)
	}
}

// span returns the column of a mark in the text of its line, and the number
// of columns below its expression.
func (l *excerptLine) span(m placedMark) (column, columns int) {
	end := min(m.end, len(l.text))
	start := min(m.start, end)
	return tty.Columns(string(l.text[:start])), max(tty.Columns(string(l.text[start:end])), 1)
}

// fit cuts a line to at most limit columns. If a mark is too far to the
// right, the line loses its start also.
func (l *excerptLine) fit(limit int) {
	if tty.Columns(string(l.text)) <= limit {
		return
	}
	first, last := len(l.text), 0
	for _, m := range l.marks {
		first, last = min(first, m.start), max(last, min(m.end, len(l.text)))
	}
	// Keep one column for the sign at the end.
	if over := tty.Columns(string(l.text[:last])) + 1 - limit; over > 0 {
		if n := leadingSpaces(l.text); over <= n {
			l.dropLeft(n)
		} else if n := min(prefixOf(l.text, over+1), first); n > 1 {
			// The sign for the lost start replaces the last lost character.
			l.dropLeft(n - 1)
			l.text = slices.Clone(l.text)
			l.text[0] = '…'
		}
	}
	if tty.Columns(string(l.text)) <= limit {
		return
	}
	kept := 0
	for columns := tty.RuneColumns(l.text[0]); columns < limit; columns += tty.RuneColumns(l.text[kept]) {
		kept++
	}
	l.text = append(l.text[:kept:kept], '…')
	for i := range l.marks {
		m := &l.marks[i]
		m.start = min(m.start, kept)
		m.end = min(m.end, kept+1)
	}
}

// prefixOf returns the number of characters at the start of text that use at
// least the given number of columns.
func prefixOf(text []rune, columns int) int {
	n := 0
	for n < len(text) && columns > 0 {
		columns -= tty.RuneColumns(text[n])
		n++
	}
	return n
}

// expression returns the start and the end of the expression that a finding
// means with the position at in a line. The position of a call is its
// parenthesis, and the position of an index expression is its bracket: the
// expression then starts before the position. Otherwise it is one token.
//
// A position after the end of the line gives the column after the last
// character.
func expression(text []rune, at int) (start, end int) {
	if at >= len(text) {
		return len(text), len(text) + 1
	}
	switch text[at] {
	case '(':
		if start := operandStart(text, at); start < at {
			return start, at
		}
		return at, at + 1
	case '[':
		if start := operandStart(text, at); start < at {
			depth := 0
			code := withoutLiterals(text)
			for i := at; i < len(code); i++ {
				switch code[i] {
				case '[':
					depth++
				case ']':
					depth--
				}
				if depth == 0 {
					return start, i + 1
				}
			}
			return start, at + 1
		}
		return at, at + 1
	}
	src := []byte(string(text[at:]))
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile("", 1, len(src)), src, nil, scanner.ScanComments)
	_, tok, lit := s.Scan()
	if !tok.IsOperator() || tok == token.SEMICOLON {
		return at, min(at+max(utf8.RuneCountInString(lit), 1), len(text))
	}
	return at, at + len(tok.String())
}

// operandStart returns the start of the operand that ends before end, such as
// s.items[i].flush in "s.items[i].flush()". It returns end if there is none.
func operandStart(text []rune, end int) int {
	text = withoutLiterals(text)
	start := end
	for start > 0 {
		r := text[start-1]
		if isIdent(r) || r == '.' {
			start--
			continue
		}
		if r != ')' && r != ']' {
			break
		}
		depth, i := 0, start-1
		for ; i >= 0; i-- {
			switch text[i] {
			case ')', ']':
				depth++
			case '(', '[':
				depth--
			}
			if depth == 0 {
				break
			}
		}
		if i < 0 {
			break
		}
		start = i
	}
	return start
}

// withoutLiterals returns a copy of a line with a space for each character of
// its string and rune literals. A bracket in a literal has no partner.
func withoutLiterals(text []rune) []rune {
	code := slices.Clone(text)
	for i := 0; i < len(text); i++ {
		quote := text[i]
		if quote != '"' && quote != '\'' && quote != '`' {
			continue
		}
		end := i + 1
		for end < len(text) && text[end] != quote {
			if text[end] == '\\' && quote != '`' {
				end++
			}
			end++
		}
		if end >= len(text) {
			break // not a complete literal: the line can be part of a raw string
		}
		for ; i < end; i++ {
			code[i] = ' '
		}
		code[end] = ' '
	}
	return code
}

func leadingSpaces(text []rune) int {
	n := 0
	for n < len(text) && text[n] == ' ' {
		n++
	}
	return n
}

// prefixWidth is the number of columns before the code, with digits columns
// for the line number.
func prefixWidth(digits int) int {
	return digits + 5
}

// excerpt writes the lines of an excerpt and the labels of its marks.
func (p *pretty) excerpt(e excerpt, digits int, severity tty.Style) {
	// Without the source line, the position must be in the text.
	for _, m := range e.loose {
		text := strings.TrimSpace(fmt.Sprintf("line %d:%d: %s", m.step.Line, m.step.Column, m.text()))
		for i, text := range append([]string{text}, m.details...) {
			style := m.style(severity)
			if i > 0 {
				style = tty.Dim
			}
			for _, line := range p.wrap(text, p.lineWidth()-2) {
				p.buf.WriteString("  " + p.paint.Paint(style, line) + "\n")
			}
		}
	}
	margin := strings.Repeat(" ", digits+3)
	for i, line := range e.lines {
		if i > 0 && line.number != e.lines[i-1].number+1 {
			p.buf.WriteString(margin + p.paint.Paint(tty.Dim, "⋮") + "\n")
		}
		p.buf.WriteString("  " + p.paint.Paint(tty.Dim, fmt.Sprintf("%*d │", digits, line.number)))
		if len(line.text) > 0 {
			p.buf.WriteString(" " + p.sourceText(line, severity))
		}
		p.buf.WriteByte('\n')
		for _, m := range line.marks {
			p.label(line, m, margin+p.paint.Paint(tty.Dim, "│")+" ", p.lineWidth()-prefixWidth(digits), severity)
		}
	}
}

// label writes the underline of a mark, its label, and its details. Each row
// starts with gutter, and has room for the given number of columns after it.
func (p *pretty) label(line excerptLine, m placedMark, gutter string, room int, severity tty.Style) {
	column, columns := line.span(m)
	row := func(indent int, style tty.Style, text string) {
		p.buf.WriteString(gutter + strings.Repeat(" ", indent) + p.paint.Paint(style, text) + "\n")
	}
	// block writes text below the underline. It starts more to the left if the
	// space at the right is small.
	block := func(style tty.Style, text string) {
		const least = 30
		avail := room - column
		if avail < least {
			avail = room
		}
		lines := p.wrap(text, avail)
		longest := 0
		for _, line := range lines {
			longest = max(longest, tty.Columns(line))
		}
		for _, line := range lines {
			row(max(min(column, room-longest), 0), style, line)
		}
	}
	sign := "~"
	if m.conflict {
		sign = "^"
	}
	underline := strings.Repeat(sign, columns)
	text := tty.Printable(m.text())
	style := m.style(severity)
	if column+columns+1+tty.Columns(text) <= room {
		row(column, style, strings.TrimSpace(underline+" "+text))
	} else {
		row(column, style, underline)
		if text != "" {
			block(style, text)
		}
	}
	for _, detail := range m.details {
		block(tty.Dim, detail)
	}
}

// sourceText returns the text of a source line for output. The expressions
// with a mark have the color of the mark. A line without a mark is dim.
func (p *pretty) sourceText(line excerptLine, severity tty.Style) string {
	if len(line.marks) == 0 {
		return p.paint.Paint(tty.Dim, string(line.text))
	}
	styles := make([]tty.Style, len(line.text))
	// Two marks can be on one expression. The defect is the important one.
	for _, conflict := range []bool{false, true} {
		for _, m := range line.marks {
			if m.conflict != conflict {
				continue
			}
			for i := m.start; i < min(m.end, len(styles)); i++ {
				styles[i] = m.style(severity)
			}
		}
	}
	var b strings.Builder
	for start := 0; start < len(styles); {
		end := start
		for end < len(styles) && styles[end] == styles[start] {
			end++
		}
		text := string(line.text[start:end])
		if styles[start] != "" {
			text = p.paint.Paint(styles[start], text)
		}
		b.WriteString(text)
		start = end
	}
	return b.String()
}

// fixDiffLine is one removed or added line in the preview of a suggested fix.
type fixDiffLine struct {
	file   string
	lineNo int
	added  bool
	text   string
}

// formatFixDiff computes the expanded, dedented removed and added lines for
// fix across all edited files, along with the largest line number and whether
// the fix spans multiple files. It returns nil if any file is unavailable.
func formatFixDiff(sources sourceColumns, fix SuggestedFix) (entries []fixDiffLine, maxLine int, multiFile bool) {
	var files []string
	byFile := make(map[string][]TextEdit)
	for _, e := range fix.Edits {
		if _, ok := byFile[e.File]; !ok {
			files = append(files, e.File)
		}
		byFile[e.File] = append(byFile[e.File], e)
	}
	for _, file := range files {
		text, ok := sources.text(file)
		if !ok {
			return nil, 0, false
		}
		hunks, err := DiffLines(text, byFile[file])
		if err != nil {
			return nil, 0, false
		}
		for _, h := range hunks {
			// Expand tabs and strip only the shared leading indentation across
			// the changed lines so multi-line fixes keep their relative structure.
			expBefore := make([]string, len(h.Before))
			expAfter := make([]string, len(h.After))
			shared := -1
			updateShared := func(s string) {
				if strings.TrimSpace(s) == "" {
					return
				}
				n := 0
				for n < len(s) && s[n] == ' ' {
					n++
				}
				if shared < 0 || n < shared {
					shared = n
				}
			}
			for i, line := range h.Before {
				expBefore[i] = displayLine(line)
				updateShared(expBefore[i])
			}
			for i, line := range h.After {
				expAfter[i] = displayLine(line)
				updateShared(expAfter[i])
			}
			if shared < 0 {
				shared = 0
			}
			for i, line := range expBefore {
				n := h.OldLine + i
				maxLine = max(maxLine, n)
				entries = append(entries, fixDiffLine{file: file, lineNo: n, added: false, text: line[min(shared, len(line)):]})
			}
			for i, line := range expAfter {
				n := h.NewLine + i
				maxLine = max(maxLine, n)
				entries = append(entries, fixDiffLine{file: file, lineNo: n, added: true, text: line[min(shared, len(line)):]})
			}
		}
	}
	return entries, maxLine, len(files) > 1
}

// diff returns the changes of a fix as lines that start with a line number
// and "-" for a removed line or "+" for an added line, preserving relative
// indentation. It returns nil if a file of the fix is not available.
func (p *pretty) diff(fix SuggestedFix) []string {
	// The most lines that the preview of one fix shows.
	const most = 8

	entries, maxLine, _ := formatFixDiff(p.sources, fix)
	if len(entries) == 0 {
		return nil
	}
	numW := len(fmt.Sprint(maxLine))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		num := p.paint.Paint(tty.Dim, fmt.Sprintf("%*d ", numW, e.lineNo))
		if e.added {
			out = append(out, num+p.paint.Paint(tty.Green, "+ "+e.text))
		} else {
			out = append(out, num+p.paint.Paint(tty.Red, "- "+e.text))
		}
	}
	if len(out) > most {
		out = append(out[:most], p.paint.Paint(tty.Dim, fmt.Sprintf("… and %s", Plural(len(out)-most, "more line"))))
	}
	return out
}

// inFileOrder returns the edits sorted by their position in each file. The files
// stay in the order of their first edits.
func inFileOrder(edits []TextEdit) []TextEdit {
	files := make(map[string]int)
	for _, e := range edits {
		if _, ok := files[e.File]; !ok {
			files[e.File] = len(files)
		}
	}
	return slices.SortedStableFunc(slices.Values(edits), func(a, b TextEdit) int {
		return cmp.Or(cmp.Compare(files[a.File], files[b.File]), cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
}

// isIdent reports whether r can be in a Go identifier.
func isIdent(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// widthOf returns the number of columns of text, without the
// sequences that the methods of tty.Painter add.
func widthOf(text string) int {
	width := 0
	for {
		before, after, found := strings.Cut(text, "\x1b")
		width += tty.Columns(before)
		if !found {
			return width
		}
		end := "m" // of a style
		if strings.HasPrefix(after, "]") {
			end = "\x1b\\" // of a link
		}
		_, text, _ = strings.Cut(after, end)
	}
}

// summary writes the last lines: the counts of the report and of the
// run, a table of the rules, and what the user can do next.
func (p *pretty) summary(r *Report) {
	var parts []string
	fixable, rated, proven := 0, 0, 0
	if n := r.Summary.Total; n == 0 {
		parts = append(parts, p.paint.Paint(tty.Green, "✔ no findings"))
	} else {
		p.buf.WriteString(p.paint.Paint(tty.Dim, strings.Repeat("─", p.width)) + "\n")
		var severities []string
		for _, s := range []string{SeverityError, SeverityWarning} {
			if c := r.Summary.BySeverity[s]; c > 0 {
				severities = append(severities, p.paint.Paint(severityStyle(s), Plural(c, s)))
			}
		}
		files := make(map[string]bool)
		for _, f := range r.Findings {
			files[f.File] = true
			if len(f.Fixes) > 0 {
				fixable++
			}
			if f.Confidence != "" {
				rated++
			}
			if f.Confidence == ConfidenceProven {
				proven++
			}
		}
		style := tty.Yellow
		if r.Summary.BySeverity[SeverityError] > 0 {
			style = tty.Red
		}
		count := p.paint.Paint(style, "✖ ") + severities[0]
		if len(severities) > 1 {
			count = fmt.Sprintf("%s (%s)", p.paint.Paint(style, "✖ "+Plural(n, "finding")), strings.Join(severities, ", "))
		}
		parts = append(parts, count+" in "+Plural(len(files), "file"))
		if rated > 0 {
			parts = append(parts, fmt.Sprintf("%d proven", proven))
		}
	}
	var run []string // about the run; these stay on one line
	if p.opts.Packages > 0 {
		run = append(run, Plural(p.opts.Packages, "package"))
	}
	if p.opts.Elapsed > 0 {
		if d := p.opts.Elapsed; d < time.Minute {
			run = append(run, fmt.Sprintf("%.1fs", d.Seconds()))
		} else {
			run = append(run, d.Round(time.Second).String())
		}
	}
	dot := p.paint.Paint(tty.Dim, " · ")
	if len(run) > 0 {
		parts = append(parts, strings.Join(run, dot))
	}
	column := 0
	for i, part := range parts {
		width := widthOf(part)
		switch {
		case i == 0:
		case column+3+width <= p.width:
			p.buf.WriteString(dot)
			column += 3
		default:
			p.buf.WriteString("\n  ")
			column = 2
		}
		p.buf.WriteString(part)
		column += width
	}
	p.buf.WriteByte('\n')

	if len(r.Summary.ByRule) > 1 {
		p.ruleTable(r.Summary.ByRule)
	}
	var hidden []string
	if n := p.opts.Accepted; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s accepted by the baseline", Plural(n, "finding")))
	}
	if n := p.opts.Filtered; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s outside the selected files", Plural(n, "finding")))
	}
	if n := p.opts.Unsure; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s without proof", Plural(n, "finding")))
	}
	if n := p.opts.Unsupported; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s without support (--confidence=unsupported)", Plural(n, "finding")))
	}
	if n := p.opts.HarmlessInTests; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s in tests, usually without an effect there (--confidence=unsupported)", Plural(n, "finding")))
	}
	if len(hidden) > 0 || r.Summary.Total > 0 {
		p.buf.WriteByte('\n')
	}
	// hint writes a named paragraph below the counts.
	hint := func(style tty.Style, name, text string) {
		for i, line := range p.wrap(text, p.width-len(name)-4) {
			if style == tty.Dim {
				line = p.paint.Paint(tty.Dim, line)
			}
			if i == 0 {
				fmt.Fprintf(&p.buf, "  %s: %s\n", p.paint.Paint(style, name), line)
			} else {
				fmt.Fprintf(&p.buf, "  %*s  %s\n", len(name), "", line)
			}
		}
	}
	if len(hidden) > 0 {
		hint(tty.Dim, "not shown", strings.Join(hidden, " · "))
	}
	if fixable > 0 {
		verb := "have"
		if fixable == 1 {
			verb = "has"
		}
		hint(tty.Green, "tip", fmt.Sprintf(`%s %s an automatic fix; run "gotcha --fix"`, Plural(fixable, "finding"), verb))
	}
	if r.Summary.Total > 0 {
		hint(tty.Green, "tip", `"gotcha explain <rule>" describes a rule and how to ignore a finding`)
	}
}

// ruleTable writes one line for each rule: the number of findings, the
// severity, the name, and what the rule finds if there is space. The rules
// with the most findings come first.
func (p *pretty) ruleTable(byRule map[string]int) {
	rules := slices.SortedFunc(maps.Keys(byRule), func(a, b string) int {
		return cmp.Or(cmp.Compare(byRule[b], byRule[a]), cmp.Compare(a, b))
	})
	countW := len(fmt.Sprint(byRule[rules[0]]))
	nameW := 0
	for _, rule := range rules {
		nameW = max(nameW, len(rule))
	}
	const least = 20 // a shorter part of a summary tells nothing
	room := p.lineWidth() - (2 + countW + 2 + len(SeverityWarning) + 2 + nameW + 2)
	p.buf.WriteByte('\n')
	for _, rule := range rules {
		info, ok := LookupRule(rule)
		severity := SeverityWarning
		if ok {
			severity = info.Severity
		}
		style := severityStyle(severity)
		fmt.Fprintf(&p.buf, "  %s  %s%*s  %s",
			p.paint.Paint(style, fmt.Sprintf("%*d", countW, byRule[rule])),
			p.paint.Paint(style, severity), len(SeverityWarning)-len(severity), "", p.paint.Paint(tty.Cyan, rule))
		if ok && room >= least {
			summary := excerptLine{text: []rune(info.Summary)}
			summary.fit(room)
			fmt.Fprintf(&p.buf, "%*s  %s", nameW-len(rule), "", p.paint.Paint(tty.Dim, string(summary.text)))
		}
		p.buf.WriteByte('\n')
	}
}

// Plural returns a count and a noun, such as "1 file", "3 files", or "2 fixes".
func Plural(n int, noun string) string {
	switch {
	case n == 1:
		return "1 " + noun
	case strings.HasSuffix(noun, "x"):
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// displayLine returns a source line as the output shows it.
func displayLine(raw string) string {
	return expandTabs(strings.TrimRight(raw, " \t\r"))
}

// expandTabs replaces each tab in s with spaces up to the next tab stop, and
// makes the other characters safe for a terminal. Each character other than a
// tab stays one character.
func expandTabs(s string) string {
	var b strings.Builder
	column := 0
	for i, part := range strings.Split(s, "\t") {
		if i > 0 {
			n := prettyTab - column%prettyTab
			b.WriteString(strings.Repeat(" ", n))
			column += n
		}
		part = tty.Printable(part)
		b.WriteString(part)
		column += tty.Columns(part)
	}
	return b.String()
}
