package swappedtarget

import (
	"errors"
	"io"
)

var ErrGone = errors.New("gone")

type result struct{ err error }

func get() error { return nil }

func Fixed(err error, r *result) bool {
	if errors.Is(ErrGone, err) { // want "in the chain of ErrGone"
		return true
	}
	if !errors.Is(io.EOF, r.err) { // want "in the chain of EOF"
		return false
	}
	return errors.Is(ErrGone, err) || errors.Is(err, ErrGone) // want "in the chain of ErrGone"
}

// NotFixed has calls and comments between the parentheses.
func NotFixed(err error) bool {
	if errors.Is(ErrGone, get()) { // want "in the chain of ErrGone"
		return true
	}
	if errors.Is((ErrGone), err) { // want "in the chain of ErrGone"
		return true
	}
	if errors.Is( // want "in the chain of EOF"
		io.EOF,
		err,
	) {
		return true
	}
	return errors.Is(ErrGone, err /* the target */) // want "in the chain of ErrGone"
}
