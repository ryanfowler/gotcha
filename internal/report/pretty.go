package report

import (
	"bytes"
	"cmp"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"maps"
	"os"
	"regexp"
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
	Accepted int
	Filtered int
	Unsure   int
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
// terminal. Each finding shows the code around its evidence steps in a
// frame, and a preview of its fix. The first finding of each rule shows
// the help text of the rule. A summary ends the output; it is also there if there are
// no findings.
//
// The format can change between versions. A program must read the
// output of WriteText, WriteJSON, or WriteSARIF.
func (r *Report) WritePretty(w io.Writer, o PrettyOptions) error {
	p := &pretty{
		opts:    o,
		paint:   tty.Painter(o.Color),
		width:   prettyDefWidth,
		sources: make(sourceColumns),
		helped:  make(map[string]bool),
	}
	if o.Width > 0 {
		p.width = min(max(o.Width, prettyMinWidth), prettyMaxWidth)
	}
	for i, f := range r.Findings {
		p.finding(f, i+1, len(r.Findings))
		p.buf.WriteByte('\n')
	}
	p.summary(r)
	_, err := w.Write(p.buf.Bytes())
	return err
}

// pretty is the state of one WritePretty call.
type pretty struct {
	opts    PrettyOptions
	paint   tty.Painter
	width   int // paragraphs wrap at this column
	buf     bytes.Buffer
	sources sourceColumns
	helped  map[string]bool // rules whose help text is already shown
}

// severityStyle returns the color of a severity.
func severityStyle(severity string) tty.Style {
	if severity == SeverityError {
		return tty.Red
	}
	return tty.Yellow
}

// mark is one evidence step that the output shows at a source position.
type mark struct {
	step     EvidenceStep
	number   int    // number of the step in the chain; 0 for no number
	conflict bool   // the step is part of the defect, not context
	via      string // the calls that lead to the step; "" for none
}

// note is a named paragraph below the source lines of a finding.
type note struct {
	style tty.Style
	name  string
	text  string
	dim   bool     // the paragraph is of low importance
	lines []string // lines below the paragraph, shown as they are
}

// finding writes one finding: the title, and a frame with the position,
// the source lines of the evidence steps, and the notes. index is the
// number of the finding, from 1, of total.
func (p *pretty) finding(f Finding, index, total int) {
	// The first line also has the rule; the next lines use that space.
	title := cmp.Or(f.Title, f.Message)
	label := fmt.Sprintf("%s[%s]: ", f.Severity, f.Rule)
	indent := strings.Repeat(" ", len(f.Severity)+2)
	lines := tty.Wrap(strings.Repeat("x", len(label)-len(indent)-1)+" "+title, p.width-len(indent))
	for i, line := range lines {
		if i == 0 {
			line = strings.TrimPrefix(line[len(label)-len(indent)-1:], " ")
			p.buf.WriteString(p.paint.Paint(severityStyle(f.Severity), f.Severity) + p.paint.Paint(tty.Dim, "["+f.Rule+"]") +
				p.paint.Paint(tty.Bold, ": "+line) + "\n")
		} else {
			p.buf.WriteString(indent + p.paint.Paint(tty.Bold, line) + "\n")
		}
	}

	marks := p.marks(f)
	excerpts := p.excerpts(f, marks)
	digits := 2
	for _, e := range excerpts {
		for _, line := range e.lines {
			digits = max(digits, len(fmt.Sprint(line.number)))
		}
	}
	// The frame is one column right of the line numbers.
	margin := strings.Repeat(" ", digits+2)
	frame := func(s string) string { return margin + p.paint.Paint(tty.Frame, s) }
	lineWidth := max(p.opts.Width, p.width)

	position := fmt.Sprintf("%s:%d:%d", RelPath(f.File, p.opts.Dir), f.Line, f.Column)
	header := []string{position}
	if fn := p.enclosingFunc(f.File, f.Line); fn != "" {
		header = append(header, "in "+fn)
	}
	if total > 1 {
		header = append(header, fmt.Sprintf("%d of %d", index, total))
	}
	// On a narrow terminal, the last parts of the header go first.
	for len(header) > 1 && len(margin)+3+utf8.RuneCountInString(strings.Join(header, " · ")) > lineWidth {
		header = header[:len(header)-1]
	}
	shownPos := position
	if p.opts.Hyperlinks {
		shownPos = tty.Painter(true).Link(tty.FileURL(f.File), position)
	}
	fmt.Fprintf(&p.buf, "%s %s%s\n", frame("╭─"), shownPos, p.paint.Paint(tty.Dim, strings.TrimPrefix(strings.Join(header, " · "), position)))

	prefixWidth := len(margin) + 2
	writeVia := func(indent int, via string) {
		if via == "" {
			return
		}
		const lead = "↳ through "
		leadWidth := utf8.RuneCountInString(lead)
		avail := lineWidth - prefixWidth - indent
		if avail >= leadWidth+utf8.RuneCountInString(via) {
			fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), strings.Repeat(" ", indent), p.paint.Paint(tty.Dim, lead+via))
			return
		}
		if avail < leadWidth+12 {
			indent = 0
			avail = max(lineWidth-prefixWidth, 20)
		}
		pad := strings.Repeat(" ", indent)
		contPad := strings.Repeat(" ", indent+leadWidth)
		for i, wline := range tty.Wrap(via, max(avail-leadWidth, 12)) {
			if i == 0 {
				fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), pad, p.paint.Paint(tty.Dim, lead+wline))
			} else {
				fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), contPad, p.paint.Paint(tty.Dim, wline))
			}
		}
	}
	markRow := func(m mark, indent, span int) {
		style := tty.Blue
		ch := "~"
		if m.conflict {
			style = severityStyle(f.Severity)
			ch = "^"
		}
		carets := strings.Repeat(ch, span)
		label := m.text()
		pad := strings.Repeat(" ", indent)
		if label == "" {
			fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), pad, p.paint.Paint(style, carets))
			writeVia(indent, m.via)
			return
		}
		avail := lineWidth - prefixWidth - indent - span - 1
		if utf8.RuneCountInString(label) <= avail {
			fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), pad, p.paint.Paint(style, carets+" "+label))
			writeVia(indent, m.via)
			return
		}
		if avail >= 20 {
			contPad := strings.Repeat(" ", indent+span+1)
			for i, wline := range tty.Wrap(label, avail) {
				if i == 0 {
					fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), pad, p.paint.Paint(style, carets+" "+wline))
				} else {
					fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), contPad, p.paint.Paint(style, wline))
				}
			}
			writeVia(indent, m.via)
			return
		}
		// Caret is too far right to fit the label inline; put the label below it.
		fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), pad, p.paint.Paint(style, carets))
		wrapWidth := max(lineWidth-prefixWidth, 20)
		wrapped := tty.Wrap(label, wrapWidth)
		longest := 0
		for _, wline := range wrapped {
			longest = max(longest, utf8.RuneCountInString(wline))
		}
		subIndent := max(min(indent, lineWidth-prefixWidth-longest), 0)
		subPad := strings.Repeat(" ", subIndent)
		for _, wline := range wrapped {
			fmt.Fprintf(&p.buf, "%s %s%s\n", frame("│"), subPad, p.paint.Paint(style, wline))
		}
		writeVia(subIndent, m.via)
	}
	looseRow := func(m mark, text string) {
		style := tty.Blue
		if m.conflict {
			style = severityStyle(f.Severity)
		}
		for _, wline := range tty.Wrap(text, max(lineWidth-prefixWidth, 20)) {
			fmt.Fprintf(&p.buf, "%s %s\n", frame("│"), p.paint.Paint(style, wline))
		}
		writeVia(0, m.via)
	}
	for _, e := range excerpts {
		if e.file != f.File {
			rel := RelPath(e.file, p.opts.Dir)
			if p.opts.Hyperlinks {
				rel = tty.Painter(true).Link(tty.FileURL(e.file), rel)
			}
			fmt.Fprintf(&p.buf, "%s %s\n", frame("├─"), rel)
		}
		// Without the source lines, the position must be in the text.
		for _, m := range e.loose {
			looseRow(m, strings.TrimSpace(fmt.Sprintf("line %d:%d: %s", m.step.Line, m.step.Column, m.text())))
		}
		for i, line := range e.lines {
			if i > 0 {
				if line.number != e.lines[i-1].number+1 {
					p.buf.WriteString(frame("┆") + " " + p.paint.Paint(tty.Dim, "…") + "\n")
					p.buf.WriteString(frame("│") + "\n")
				} else if line.gap {
					p.buf.WriteString(frame("│") + "\n")
				}
			}
			number := p.paint.Paint(tty.Frame, fmt.Sprintf("%*d", digits, line.number))
			p.buf.WriteString(strings.TrimRight(fmt.Sprintf(" %s %s %s", number, p.paint.Paint(tty.Frame, "│"), p.sourceText(line)), " ") + "\n")
			for j, m := range line.marks {
				markRow(m, line.carets[j], line.spans[j])
			}
		}
	}

	// The help of a rule is the same for each of its findings: the
	// first one shows it.
	var notes []note
	if f.Confidence != "" {
		notes = append(notes, note{style: tty.Cyan, name: "impact", text: f.Impact.text()},
			note{style: tty.Cyan, name: "trigger", text: f.Trigger})
		if len(f.Assumptions) > 0 {
			notes = append(notes, note{style: tty.Cyan, name: "assumes", text: strings.Join(f.Assumptions, " ")})
		}
	}
	info, known := LookupRule(f.Rule)
	first := known && !p.helped[f.Rule]
	if first {
		p.helped[f.Rule] = true
		notes = append(notes, note{style: tty.Cyan, name: "help", text: info.Help})
	}
	if len(f.Fixes) > 0 {
		fix := note{style: tty.Green, name: "fix", text: f.Fixes[0].Message + `; run "gotcha -fix" to apply it`}
		if !p.opts.NoSource {
			fix.lines = p.diff(f.Fixes[0])
		}
		notes = append(notes, fix)
	}
	if first {
		notes = append(notes, note{style: tty.Dim, name: "ignore", dim: true,
			text: fmt.Sprintf("//gotcha:ignore %s <reason>", f.Rule)})
	}
	if len(notes) == 0 {
		p.buf.WriteString(frame("╰─") + "\n")
	}
	for i, n := range notes {
		// The frame continues at the left of each note but the last.
		corner, side := frame("├─"), frame("│")
		if i == len(notes)-1 {
			corner, side = frame("╰─"), margin+" "
		}
		indent := strings.Repeat(" ", len(n.name)+3)
		for j, text := range tty.Wrap(n.text, p.width-len(margin)-2-len(indent)) {
			if n.dim {
				text = p.paint.Paint(tty.Dim, text)
			}
			if j == 0 {
				fmt.Fprintf(&p.buf, "%s %s: %s\n", corner, p.paint.Paint(n.style, n.name), text)
			} else {
				fmt.Fprintf(&p.buf, "%s %s%s\n", side, indent, text)
			}
		}
		for _, line := range n.lines {
			fmt.Fprintf(&p.buf, "%s %s%s\n", side, indent, line)
		}
	}
}

// text returns the label of a mark with its number.
func (m mark) text() string {
	if m.number > 0 {
		return fmt.Sprintf("%d. %s", m.number, m.step.Label)
	}
	return m.step.Label
}

// marks returns the evidence steps of a finding that the output shows
// at a source position. A chain of call steps has no marks: it becomes
// the "via" text of the step that the calls lead to. A finding whose
// evidence does not include its own position gets a last mark there, so
// that the user always sees that position.
func (p *pretty) marks(f Finding) []mark {
	atFinding := func(e EvidenceStep) bool { return e.File == f.File && e.Line == f.Line && e.Column == f.Column }
	var marks []mark
	var calls []string
	for _, step := range f.Evidence {
		if step.Kind == StepCall {
			calls = append(calls, p.callee(f, step))
			continue
		}
		marks = append(marks, mark{
			step:     step,
			conflict: step.Kind == StepConflict || atFinding(step),
			via:      strings.Join(calls, " → "),
		})
		calls = nil
	}
	numbered := len(marks) > 1
	for i := range marks {
		if numbered {
			marks[i].number = i + 1
		}
	}
	if !slices.ContainsFunc(marks, func(m mark) bool { return atFinding(m.step) }) {
		label := ""
		if len(marks) > 0 {
			label = "reported here"
		}
		marks = append(marks, mark{
			step:     EvidenceStep{File: f.File, Line: f.Line, Column: f.Column, Label: label},
			conflict: true,
			via:      strings.Join(calls, " → "),
		})
	}
	return marks
}

// callee describes a call step for the "via" text of a mark, as
// "flush (line 21)". The position of a call step is the parenthesis
// after the function; the name comes from the source line. Without the
// source, the text is the position only.
func (p *pretty) callee(f Finding, step EvidenceStep) string {
	where := fmt.Sprintf("line %d", step.Line)
	if step.File != f.File {
		where = fmt.Sprintf("%s:%d", RelPath(step.File, p.opts.Dir), step.Line)
	}
	raw, ok := p.sources.line(step.File, step.Line)
	if !ok || p.opts.NoSource {
		return "the call at " + where
	}
	end := min(max(step.Column-1, 0), len(raw))
	start := end
	for start > 0 && (isIdent(rune(raw[start-1])) || raw[start-1] == '.') {
		start--
	}
	if start == end {
		return "the call at " + where
	}
	return fmt.Sprintf("%s (%s)", raw[start:end], where)
}

// excerpt is a part of one file that a finding shows.
type excerpt struct {
	file  string
	lines []excerptLine // in the order of the file
	loose []mark        // the marks, if the source lines are not available
}

// excerptLine is one source line of an excerpt and the marks on it.
type excerptLine struct {
	number  int
	text    []rune // the line with spaces for tabs, without the shared indentation
	marks   []mark // in the order of the evidence chain
	carets  []int  // for each mark, the index in text of its token
	spans   []int  // for each mark, the number of characters of its token
	context bool   // true for a surrounding context line added outside the marked run
	gap     bool   // true for the first line of a new run after a previous run
}

// excerpts returns the source lines that a finding shows: one excerpt
// for each file, the file of the finding first. An excerpt has the
// lines with marks, and the lines between two of them if they are few.
// The reader then sees the code as it is written, and the numbers of
// the marks give the order of the events.
//
// The lines lose the indentation that they all share. A line that is
// longer than the terminal is cut.
func (p *pretty) excerpts(f Finding, marks []mark) []excerpt {
	// The most lines without a mark that an excerpt shows between two
	// lines with marks. A larger distance becomes a gap.
	const bridge = 3

	files := []string{f.File}
	byFile := make(map[string][]mark)
	for _, m := range marks {
		if !slices.Contains(files, m.step.File) {
			files = append(files, m.step.File)
		}
		byFile[m.step.File] = append(byFile[m.step.File], m)
	}
	var out []excerpt
	for _, file := range files {
		e := excerpt{file: file}
		_, available := p.sources.line(file, 1)
		if p.opts.NoSource || !available {
			e.loose = byFile[file]
			out = append(out, e)
			continue
		}
		byLine := make(map[int][]mark)
		for _, m := range byFile[file] {
			if _, ok := p.sources.line(file, m.step.Line); ok {
				byLine[m.step.Line] = append(byLine[m.step.Line], m)
			} else {
				e.loose = append(e.loose, m)
			}
		}
		// A run is a sequence of lines without a gap. The lines of a
		// run are in the order of the file. The runs are in the order
		// of their first events: code in another function comes where
		// the chain of events enters it.
		var runs [][]excerptLine
		numbers := slices.Sorted(maps.Keys(byLine))
		for i, number := range numbers {
			if i == 0 || number-numbers[i-1]-1 > bridge || p.declarationEnds(file, numbers[i-1]+1, number) {
				runs = append(runs, nil)
			} else {
				for between := numbers[i-1] + 1; between < number; between++ {
					runs[len(runs)-1] = append(runs[len(runs)-1], excerptLine{number: between})
				}
			}
			runs[len(runs)-1] = append(runs[len(runs)-1], excerptLine{number: number, marks: byLine[number]})
		}
		// Add one non-blank line of surrounding context before and after each
		// run, staying inside the same top-level declaration and avoiding
		// duplicate lines across runs.
		used := make(map[int]bool)
		for _, run := range runs {
			for _, l := range run {
				used[l.number] = true
			}
		}
		isTopDecl := func(text string) bool {
			for _, prefix := range []string{"func ", "type ", "var ", "const "} {
				if strings.HasPrefix(text, prefix) {
					return true
				}
			}
			return false
		}
		for i, run := range runs {
			firstText, _ := p.sources.line(file, run[0].number)
			if prev := run[0].number - 1; prev >= 1 && !used[prev] && !isTopDecl(firstText) {
				if text, ok := p.sources.line(file, prev); ok && strings.TrimSpace(text) != "" && !strings.HasPrefix(text, "}") {
					run = append([]excerptLine{{number: prev, context: true}}, run...)
					used[prev] = true
				}
			}
			lastNum := run[len(run)-1].number
			lastText, _ := p.sources.line(file, lastNum)
			if !strings.HasPrefix(lastText, "}") {
				if next := lastNum + 1; !used[next] {
					if text, ok := p.sources.line(file, next); ok && strings.TrimSpace(text) != "" && !isTopDecl(text) && !(len(lastText) > 0 && lastText[0] != ' ' && lastText[0] != '\t' && strings.HasPrefix(text, "//")) {
						run = append(run, excerptLine{number: next, context: true})
						used[next] = true
					}
				}
			}
			runs[i] = run
		}
		firstEvent := func(run []excerptLine) int {
			first := len(marks)
			for _, line := range run {
				for _, m := range line.marks {
					first = min(first, slices.Index(marks, m))
				}
			}
			return first
		}
		slices.SortStableFunc(runs, func(a, b []excerptLine) int { return cmp.Compare(firstEvent(a), firstEvent(b)) })
		for i := 1; i < len(runs); i++ {
			runs[i][0].gap = true
		}
		e.lines = slices.Concat(runs...)
		out = append(out, e)
	}

	// Read the lines and find the maximum line-number width.
	digits := 2
	for i := range out {
		for j := range out[i].lines {
			line := &out[i].lines[j]
			raw, _ := p.sources.line(out[i].file, line.number)
			line.text = []rune(strings.TrimRight(expandTabs(raw), " \r"))
			for _, m := range line.marks {
				column := min(max(m.step.Column-1, 0), len(raw))
				line.carets = append(line.carets, utf8.RuneCountInString(expandTabs(raw[:column])))
			}
			digits = max(digits, len(fmt.Sprint(line.number)))
		}
	}
	// A source line starts after the margin, the frame, and one space.
	limit := prettyCut
	if p.opts.Width > 0 {
		limit = max(p.opts.Width, prettyMinWidth)
	}
	limit -= digits + 4

	leadingSpaces := func(runes []rune) int {
		n := 0
		for n < len(runes) && runes[n] == ' ' {
			n++
		}
		return n
	}

	// For each run, drop any surrounding context line whose smaller
	// indentation would push a marked token past limit, then strip the
	// shared indentation of the remaining lines in the run.
	for i := range out {
		var kept []excerptLine
		for start := 0; start < len(out[i].lines); {
			end := start + 1
			for end < len(out[i].lines) && !out[i].lines[end].gap {
				end++
			}
			run := out[i].lines[start:end]
			start = end

			coreShared := -1
			maxMarkEnd := 0
			for j := range run {
				line := &run[j]
				if !line.context && len(line.text) > 0 {
					b := leadingSpaces(line.text)
					if coreShared < 0 || b < coreShared {
						coreShared = b
					}
				}
				for k := range line.marks {
					c := line.carets[k]
					span := 0
					for c+span < len(line.text) && isIdent(line.text[c+span]) {
						span++
					}
					span = max(span, 1)
					maxMarkEnd = max(maxMarkEnd, c+span)
				}
			}
			if coreShared < 0 {
				coreShared = 0
			}
			// Drop leading or trailing context lines that would push a marked
			// token past limit.
			hadGap := run[0].gap
			if len(run) > 1 && run[0].context && maxMarkEnd-min(coreShared, leadingSpaces(run[0].text)) > limit {
				run = run[1:]
				run[0].gap = hadGap
			}
			if len(run) > 1 && run[len(run)-1].context && maxMarkEnd-min(coreShared, leadingSpaces(run[len(run)-1].text)) > limit {
				run = run[:len(run)-1]
			}
			runShared := -1
			for j := range run {
				if len(run[j].text) == 0 {
					continue
				}
				b := leadingSpaces(run[j].text)
				if runShared < 0 || b < runShared {
					runShared = b
				}
			}
			if runShared < 0 {
				runShared = 0
			}
			for j := range run {
				line := &run[j]
				line.text = line.text[min(runShared, len(line.text)):]
				last := 0 // end of the last token with a mark
				for k := range line.marks {
					caret := max(line.carets[k]-runShared, 0)
					// The token is the identifier at the caret, or one character.
					span := 0
					for caret+span < len(line.text) && isIdent(line.text[caret+span]) {
						span++
					}
					span = max(span, 1)
					line.carets[k] = caret
					line.spans = append(line.spans, span)
					last = max(last, caret+span)
				}
				// Cut a long line, but not in or before a token with a mark.
				if len(line.text) > limit && last < limit {
					line.text = append(line.text[:limit-1:limit-1], '…')
				}
			}
			kept = append(kept, run...)
		}
		out[i].lines = kept
	}
	return out
}

// declarationEnds reports whether a declaration at the top level of a
// file ends or starts in the lines from first to last-1. Two functions
// are not one piece of code, also if they are near each other.
func (p *pretty) declarationEnds(file string, first, last int) bool {
	for number := first; number < last; number++ {
		if text, _ := p.sources.line(file, number); strings.HasPrefix(text, "}") || strings.HasPrefix(text, "func ") {
			return true
		}
	}
	return false
}

// sourceText returns the text of a source line for output. The tokens
// with a mark are bold, and Go keywords, strings, and comments get subtle
// syntax coloring when colors are enabled. A line without a mark is dim:
// it is context around or between the marked lines.
func (p *pretty) sourceText(line excerptLine) string {
	if len(line.marks) == 0 {
		return p.paint.Paint(tty.Dim, string(line.text))
	}
	if !p.opts.Color {
		return string(line.text)
	}
	styles := make([]tty.Style, len(line.text))
	highlightGoLine(line.text, styles)
	for k := range line.marks {
		for i := line.carets[k]; i < min(line.carets[k]+line.spans[k], len(styles)); i++ {
			styles[i] = tty.Bold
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
			b.WriteString(p.paint.Paint(styles[start], text))
		} else {
			b.WriteString(text)
		}
		start = end
	}
	return b.String()
}

// highlightGoLine fills styles with lightweight Go syntax styles (comments,
// keywords, and string/rune literals) for a single line of source text.
// Because each line is scanned in isolation, lines inside multi-line raw
// strings or block comments are highlighted on a best-effort basis.
func highlightGoLine(runes []rune, styles []tty.Style) {
	src := []byte(string(runes))
	if len(src) == 0 {
		return
	}
	// Map byte offsets to rune indices for UTF-8 safety.
	byteToRune := make([]int, len(src)+1)
	ri := 0
	for bi := 0; bi < len(src); {
		_, size := utf8.DecodeRune(src[bi:])
		for j := range size {
			byteToRune[bi+j] = ri
		}
		bi += size
		ri++
	}
	byteToRune[len(src)] = ri

	fset := token.NewFileSet()
	tf := fset.AddFile("", 1, len(src))
	var s scanner.Scanner
	s.Init(tf, src, nil, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		var st tty.Style
		switch {
		case tok == token.COMMENT:
			st = tty.Dim
		case tok.IsKeyword():
			st = tty.Keyword
		case tok == token.STRING || tok == token.CHAR:
			st = tty.Literal
		default:
			continue
		}
		startOff := tf.Offset(pos)
		endOff := min(startOff+len(lit), len(src))
		if startOff < 0 || startOff >= endOff {
			continue
		}
		rStart, rEnd := byteToRune[startOff], byteToRune[endOff]
		for i := rStart; i < min(rEnd, len(styles)); i++ {
			styles[i] = st
		}
	}
}

// funcDecl matches the first line of a function declaration in source
// that gofmt formatted. The groups are the receiver type and the name.
var funcDecl = regexp.MustCompile(`^func (?:\(\s*(?:\w+\s+)?\*?(\w+)[^)]*\)\s*)?(\w+)`)

// enclosingFunc returns the name of the function declaration that a
// line is in, as "Sum" or "Store.Peek". It returns "" if it finds none.
func (p *pretty) enclosingFunc(file string, line int) string {
	if p.opts.NoSource {
		return ""
	}
	for at := line; at >= 1; at-- {
		text, ok := p.sources.line(file, at)
		if !ok {
			return ""
		}
		if m := funcDecl.FindStringSubmatch(text); m != nil {
			if m[1] != "" {
				return m[1] + "." + m[2]
			}
			return m[2]
		}
		// A brace in the first column ends the declaration above: the
		// line is not in a function declaration.
		if at < line && strings.HasPrefix(text, "}") {
			return ""
		}
	}
	return ""
}

// diff returns the changes of a fix as lines that start with a line number
// and "-" for a removed line or "+" for an added line, preserving relative
// indentation. It returns nil if a file of the fix is not available.
func (p *pretty) diff(fix SuggestedFix) []string {
	// The most lines that the preview of one fix shows.
	const most = 8

	type diffLine struct {
		lineNo int
		added  bool
		text   string
	}
	var entries []diffLine
	maxLine := 0
	delta := make(map[string]int) // running new-file line offset per file
	for _, edit := range fix.Edits {
		data, err := os.ReadFile(edit.File)
		if err != nil || edit.Start < 0 || edit.End < edit.Start || edit.End > len(data) {
			return nil
		}
		// Compare the whole lines that the edit touches.
		from := bytes.LastIndexByte(data[:edit.Start], '\n') + 1
		to := len(data)
		if i := bytes.IndexByte(data[edit.End:], '\n'); i >= 0 {
			to = edit.End + i
		}
		startLine := bytes.Count(data[:from], []byte{'\n'}) + 1
		before := strings.Split(string(data[from:to]), "\n")
		after := strings.Split(string(data[from:edit.Start])+edit.NewText+string(data[edit.End:to]), "\n")
		// An edit that adds whole lines does not change the lines around them.
		for len(before) > 0 && len(after) > 0 && before[0] == after[0] {
			before, after = before[1:], after[1:]
			startLine++
		}
		for len(before) > 0 && len(after) > 0 && before[len(before)-1] == after[len(after)-1] {
			before, after = before[:len(before)-1], after[:len(after)-1]
		}
		// Expand tabs and strip only the shared leading indentation across
		// the changed lines so multi-line fixes keep their relative structure.
		expBefore := make([]string, len(before))
		expAfter := make([]string, len(after))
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
		for i, line := range before {
			expBefore[i] = strings.TrimRight(expandTabs(line), " \r")
			updateShared(expBefore[i])
		}
		for i, line := range after {
			expAfter[i] = strings.TrimRight(expandTabs(line), " \r")
			updateShared(expAfter[i])
		}
		if shared < 0 {
			shared = 0
		}
		for i, line := range expBefore {
			n := startLine + i
			maxLine = max(maxLine, n)
			entries = append(entries, diffLine{lineNo: n, added: false, text: line[min(shared, len(line)):]})
		}
		newStart := startLine + delta[edit.File]
		for i, line := range expAfter {
			n := newStart + i
			maxLine = max(maxLine, n)
			entries = append(entries, diffLine{lineNo: n, added: true, text: line[min(shared, len(line)):]})
		}
		delta[edit.File] += len(after) - len(before)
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
		out = append(out[:most], p.paint.Paint(tty.Dim, fmt.Sprintf("… and %s", plural(len(out)-most, "more line"))))
	}
	return out
}

// isIdent reports whether r can be in a Go identifier.
func isIdent(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// summary writes the last lines: the counts of the report and of the
// run, a table of the rules, and what the user can do next.
func (p *pretty) summary(r *Report) {
	var parts []string
	fixable := 0
	hasLockMatrix := false
	if n := r.Summary.Total; n == 0 {
		parts = append(parts, p.paint.Paint(tty.Green, "✔ no findings"))
	} else {
		p.buf.WriteString(p.paint.Paint(tty.Dim, strings.Repeat("─", p.width)) + "\n")
		var severities []string
		for _, s := range []string{SeverityError, SeverityWarning} {
			if c := r.Summary.BySeverity[s]; c > 0 {
				severities = append(severities, p.paint.Paint(severityStyle(s), plural(c, s)))
			}
		}
		files := make(map[string]bool)
		for _, f := range r.Findings {
			files[f.File] = true
			if len(f.Fixes) > 0 {
				fixable++
			}
			if f.Struct != "" {
				hasLockMatrix = true
			}
		}
		style := tty.Yellow
		if r.Summary.BySeverity[SeverityError] > 0 {
			style = tty.Red
		}
		parts = append(parts, fmt.Sprintf("%s (%s) in %s", p.paint.Paint(style, "✖ "+plural(n, "finding")),
			strings.Join(severities, ", "), plural(len(files), "file")))
	}
	if p.opts.Packages > 0 {
		parts = append(parts, plural(p.opts.Packages, "package"))
	}
	if p.opts.Elapsed > 0 {
		if d := p.opts.Elapsed; d < time.Minute {
			parts = append(parts, fmt.Sprintf("%.1fs", d.Seconds()))
		} else {
			parts = append(parts, d.Round(time.Second).String())
		}
	}
	p.buf.WriteString(strings.Join(parts, p.paint.Paint(tty.Dim, " · ")) + "\n")

	if len(r.Summary.ByRule) > 1 {
		p.ruleTable(r.Summary.ByRule)
	}
	var hidden []string
	if n := p.opts.Accepted; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s accepted by the baseline", plural(n, "finding")))
	}
	if n := p.opts.Filtered; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s outside the selected files", plural(n, "finding")))
	}
	if n := p.opts.Unsure; n > 0 {
		hidden = append(hidden, fmt.Sprintf("%s without proof", plural(n, "finding")))
	}
	if len(hidden) > 0 || r.Summary.Total > 0 {
		p.buf.WriteByte('\n')
	}
	// hint writes a named paragraph below the counts.
	hint := func(style tty.Style, name, text string) {
		for i, line := range tty.Wrap(text, p.width-len(name)-4) {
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
		hint(tty.Green, "tip", fmt.Sprintf(`%s %s an automatic fix; run "gotcha -fix"`, plural(fixable, "finding"), verb))
	}
	if hasLockMatrix {
		hint(tty.Green, "tip", `run "gotcha -serve" to inspect the lock matrices in a browser`)
	}
	if r.Summary.Total > 0 {
		hint(tty.Green, "tip", `"gotcha explain <rule>" describes a rule and how to ignore a finding`)
	}
}

// ruleTable writes one line for each rule: the number of findings, the
// severity, the name, and a proportional bar when space allows. The rules
// with the most findings come first.
func (p *pretty) ruleTable(byRule map[string]int) {
	rules := slices.SortedFunc(maps.Keys(byRule), func(a, b string) int {
		return cmp.Or(cmp.Compare(byRule[b], byRule[a]), cmp.Compare(a, b))
	})
	most := byRule[rules[0]]
	countW := len(fmt.Sprint(most))
	sevW := len(SeverityWarning)
	nameW := 0
	for _, rule := range rules {
		nameW = max(nameW, len(rule))
	}
	const maxBar = 12
	showBar := 2+countW+2+sevW+2+nameW+2+maxBar <= p.width
	p.buf.WriteByte('\n')
	for _, rule := range rules {
		severity := SeverityWarning
		if info, ok := LookupRule(rule); ok {
			severity = info.Severity
		}
		st := severityStyle(severity)
		count := fmt.Sprintf("%*d", countW, byRule[rule])
		sevPad := strings.Repeat(" ", sevW-len(severity))
		if showBar {
			barLen := max(1, (byRule[rule]*maxBar+most/2)/most)
			namePad := strings.Repeat(" ", nameW-len(rule))
			bar := strings.Repeat("━", barLen)
			fmt.Fprintf(&p.buf, "  %s  %s%s  %s%s  %s\n",
				p.paint.Paint(st, count), p.paint.Paint(st, severity), sevPad,
				rule, namePad, p.paint.Paint(st, bar))
		} else {
			fmt.Fprintf(&p.buf, "  %s  %s%s  %s\n",
				p.paint.Paint(st, count), p.paint.Paint(st, severity), sevPad, rule)
		}
	}
}

// plural returns a count and a noun, such as "1 file" or "3 files".
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// expandTabs replaces each tab in s with spaces up to the next tab stop.
func expandTabs(s string) string {
	if !strings.Contains(s, "\t") {
		return s
	}
	var b strings.Builder
	column := 0
	for _, r := range s {
		if r != '\t' {
			b.WriteRune(r)
			column++
			continue
		}
		n := prettyTab - column%prettyTab
		b.WriteString(strings.Repeat(" ", n))
		column += n
	}
	return b.String()
}
