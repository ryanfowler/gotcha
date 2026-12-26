package main

import (
	"flag"
	"fmt"
	"strings"
	"unicode/utf8"
)

// shortFlags maps the letter of each short flag to the name of its long flag.
// The letter h is not here: it always asks for help.
var shortFlags = map[string]string{
	"f": "format",
	"j": "jobs",
	"o": "out",
}

// parseFlags sets the flags of fs from args, and returns the operands. It
// replaces fs.Parse, and uses the syntax of POSIX with the long flags of GNU:
//
//   - --name=value, or --name value. A boolean flag takes a value only after "=".
//   - -x value, -xvalue, or -x=value for a short flag. Short flags can share one
//     hyphen, as in -xyz.
//   - Flags and operands can be in any order. All arguments after -- are operands,
//     and so is a single hyphen.
//
// For -h and --help, it returns flag.ErrHelp.
func parseFlags(fs *flag.FlagSet, args []string) (operands []string, err error) {
	// set gives a flag its value. If the argument has no value, the value is
	// the next argument, or true for a boolean flag. The label names the
	// flag in errors.
	set := func(label string, f *flag.Flag, value string, hasValue bool) error {
		if !hasValue {
			switch {
			case isBool(f):
				value = "true"
			case len(args) == 0:
				return fmt.Errorf("the flag %s needs a value", label)
			default:
				value, args = args[0], args[1:]
			}
		}
		if err := fs.Set(f.Name, value); err != nil {
			return fmt.Errorf("invalid value %q for the flag %s: %w", value, label, err)
		}
		return nil
	}

	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			return append(operands, args...), nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
			continue
		}

		if long, ok := strings.CutPrefix(arg, "--"); ok {
			name, value, hasValue := strings.Cut(long, "=")
			if name == "help" {
				return nil, flag.ErrHelp
			}
			f := fs.Lookup(name)
			if f == nil {
				return nil, fmt.Errorf("unknown flag --%s", name)
			}
			if err := set("--"+name, f, value, hasValue); err != nil {
				return nil, err
			}
			continue
		}

		// Without this error, -out=x, the syntax of earlier versions, would
		// silently write to the file "ut=x".
		name, _, _ := strings.Cut(arg[1:], "=")
		if len(name) > 1 && (name == "help" || fs.Lookup(name) != nil) {
			return nil, fmt.Errorf("write the flag -%s with two hyphens, as --%s", name, name)
		}
		for shorts := arg[1:]; shorts != ""; {
			_, size := utf8.DecodeRuneInString(shorts)
			letter := shorts[:size]
			shorts = shorts[size:]
			if letter == "h" {
				return nil, flag.ErrHelp
			}
			f := fs.Lookup(shortFlags[letter])
			if f == nil {
				return nil, fmt.Errorf("unknown flag -%s in %q", letter, arg)
			}
			value, hasValue := strings.CutPrefix(shorts, "=")
			if !isBool(f) {
				hasValue = shorts != ""
			}
			if hasValue || !isBool(f) {
				shorts = ""
			}
			if err := set("-"+letter, f, value, hasValue); err != nil {
				return nil, err
			}
		}
	}
	return operands, nil
}

// isBool reports whether a flag needs no value.
func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}
