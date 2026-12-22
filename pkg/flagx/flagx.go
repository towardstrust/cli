package flagx

import (
	"errors"
	"flag"
	"io"
	"strings"
)

var ErrHelp = flag.ErrHelp

type boolFlag interface {
	IsBoolFlag() bool
}

// ParseInterspersed parses flags using fs while allowing flags and positional arguments
// in any order (e.g. `tt domains example.com --json` as well as `tt domains --json example.com`),
// stopping flag scanning at an explicit `--` separator.
func ParseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)

	var flagArgs []string
	var posArgs []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if arg == "-h" || arg == "--help" || arg == "-help" {
			return nil, ErrHelp
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posArgs = append(posArgs, arg)
			continue
		}

		// Strip leading `-` or `--`
		trimmed := strings.TrimPrefix(arg, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		name, _, hasEq := strings.Cut(trimmed, "=")
		f := fs.Lookup(name)
		flagArgs = append(flagArgs, arg)
		if !hasEq && f != nil {
			isBool := false
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				isBool = true
			}
			if !isBool && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, ErrHelp
		}
		return nil, err
	}
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, nil
}
