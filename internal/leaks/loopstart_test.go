package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLoopStart tests a loop that gives a file away in each iteration. If the loop
// always has an iteration, the file has an owner after it.
func TestLoopStart(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"io"
	"os"
)

type sink struct{ w io.Writer }

const workers = 2

func GoodMap(name string) (map[int]*sink, error) {
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	sinks := make(map[int]*sink)
	for id, label := range map[int]string{1: "web", 2: "push"} {
		println(label)
		sinks[id] = &sink{f}
	}
	return sinks, nil
}

func GoodSlice(name string) ([]*sink, error) {
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	var sinks []*sink
	for range []string{"web", "push"} {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

func GoodArray(name string) ([]*sink, error) {
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	var sinks []*sink
	for range [2]string{"web", "push"} {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

func GoodCount(name string) ([]*sink, error) {
	f, err := os.Create(name)
	if err != nil {
		return nil, err
	}
	var sinks []*sink
	for i := 0; i < workers; i++ {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

// The caller can give no labels.
func BadParam(name string, labels []string) ([]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	var sinks []*sink
	for range labels {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

// The function removes the entries before the loop.
func BadEmptyMap(name string, all bool) (map[int]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	labels := map[int]string{1: "web"}
	if !all {
		delete(labels, 1)
	}
	sinks := make(map[int]*sink)
	for id := range labels {
		sinks[id] = &sink{f}
	}
	return sinks, nil
}

func BadClearedMap(name string) (map[int]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	labels := map[int]string{1: "web"}
	clear(labels)
	sinks := make(map[int]*sink)
	for id := range labels {
		sinks[id] = &sink{f}
	}
	return sinks, nil
}

func BadPart(name string) ([]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	labels := [2]string{"web", "push"}
	var sinks []*sink
	for range labels[2:] {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

// The sum overflows to 0.
func BadOverflow(name string) ([]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	var sinks []*sink
	for i := uint8(255); i+1 > 10; i++ {
		sinks = append(sinks, &sink{f})
	}
	return sinks, nil
}

func BadNoEntry(name string) (map[int]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	sinks := make(map[int]*sink)
	for id := range map[int]string{} {
		sinks[id] = &sink{f}
	}
	return sinks, nil
}

// The loop does not use the file, and the path goes on after it.
func BadUnused(name string) error {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return err
	}
	for id, label := range map[int]string{1: "web", 2: "push"} {
		println(id, label)
	}
	for i := 0; i < workers; i++ {
		println(i)
	}
	_, err = f.WriteString(name)
	return err
}

// One iteration does not keep the file.
func BadSometimes(name string) (map[int]*sink, error) {
	f, err := os.Create(name) // want "is not closed"
	if err != nil {
		return nil, err
	}
	sinks := make(map[int]*sink)
	for id, label := range map[int]string{1: "web", 2: "push"} {
		if label == name {
			sinks[id] = &sink{f}
		}
	}
	return sinks, nil
}
`)
}
