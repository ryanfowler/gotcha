package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestSlicePastCheck(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIndexPastCheck, `package p

import (
	"bytes"
	"encoding/binary"
	"strings"
)

func BadMask(key string) string {
	if len(key) <= 8 {
		return ""
	}
	return key[:10] // want "at least 9, so the limit 10 of the slice expression can be out of range, and the code then panics; examine if the length is at least 10"
}

func BadRest(text string) string {
	if len(text) > 1 {
		return text[3:] // want "at least 2, so the limit 3 of the slice expression can be out of range"
	}
	return ""
}

func BadStart(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	return args[2:] // want "at least 1, so the limit 2 of the slice expression can be out of range"
}

func BadNumber(data []byte) uint32 {
	if len(data) < 2 {
		return 0
	}
	return binary.BigEndian.Uint32(data) // want "at least 2, so the number of 4 bytes at 0 can be out of range, and the code then panics; examine if the length is at least 4"
}

func BadNumberAt(data []byte) uint64 {
	if len(data) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(data[4:]) // want "at least 8, so the number of 8 bytes at 4 can be out of range"
}

func GoodEqual(text string) string {
	if len(text) < 3 {
		return ""
	}
	return text[:3] + text[3:]
}

func GoodPrefix(text string) string {
	if len(text) > 0 && strings.HasPrefix(text, "id:") {
		return text[3:]
	}
	return ""
}

func GoodNumber(data []byte) uint32 {
	if len(data) < 8 {
		return 0
	}
	return binary.BigEndian.Uint32(data) + binary.BigEndian.Uint32(data[4:])
}

// The buffer has a capacity of at least 64.
func GoodCapacity(text string) []byte {
	var b bytes.Buffer
	b.WriteString(text)
	data := b.Bytes()
	if len(data) == 0 {
		return nil
	}
	return data[:40]
}

func GoodRoom() []byte {
	data := make([]byte, 1, 16)
	if len(data) < 1 {
		return nil
	}
	return data[:8]
}

// The program wrote the value with its full size.
func GoodValue(value []byte) (uint32, []byte) {
	if len(value) == 0 {
		return 0, nil
	}
	return binary.BigEndian.Uint32(value), value[4:]
}

// The length of the data is a multiple of 8.
func GoodSteps(data []byte) (sum uint64) {
	for len(data) > 0 {
		sum += uint64(binary.BigEndian.Uint32(data))
		data = data[4:]
		sum += uint64(binary.BigEndian.Uint32(data))
		data = data[4:]
	}
	return sum
}
`)
}
