package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestUnitlessDuration(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnitlessDuration, `package p

import (
	"context"
	"net/http"
	"time"
)

type config struct {
	IntervalSeconds int
	timeout_ms      int64
	Interval        time.Duration
	Count           int
}

const limit = 5

func Bad(ctx context.Context, cfg config, seconds int) {
	time.Sleep(10) // want "Sleep gets 10 nanoseconds, because the number has no unit; multiply it by a unit, such as time.Second"
	_, cancel := context.WithTimeout(ctx, limit) // want "WithTimeout gets 5 nanoseconds"
	defer cancel()
	_ = &http.Client{Timeout: 30} // want "Timeout gets 30 nanoseconds"
	time.Sleep(time.Duration(cfg.IntervalSeconds)) // want "Sleep gets IntervalSeconds nanoseconds, although the name of the variable has a different unit"
	<-time.After(time.Duration(seconds)) // want "After gets seconds nanoseconds"
	time.Sleep(time.Duration(cfg.timeout_ms)) // want "Sleep gets timeout_ms nanoseconds"
}

func Good(ctx context.Context, cfg config, seconds int) {
	time.Sleep(10 * time.Millisecond)
	time.Sleep(0)
	time.Sleep(1)
	time.Sleep(time.Duration(seconds) * time.Second)
	time.Sleep(time.Duration(cfg.IntervalSeconds) * time.Second)
	time.Sleep(cfg.Interval)
	time.Sleep(time.Duration(cfg.Count))
	_ = &http.Client{Timeout: 30 * time.Second}
	_ = &http.Client{}
}

type duration int64

type file struct{ RefreshSeconds duration }

func GoodType(f file) {
	time.Sleep(time.Duration(f.RefreshSeconds))
	time.Sleep(time.Duration(int(f.RefreshSeconds)))
}

func BadNames(cfg struct{ Seconds, TTLSec, DelayMin int }, hours int) {
	time.Sleep(time.Duration(cfg.Seconds)) // want "Seconds nanoseconds"
	time.Sleep(time.Duration(cfg.TTLSec))  // want "TTLSec nanoseconds"
	time.Sleep(time.Duration(hours))       // want "hours nanoseconds"
	time.Sleep(time.Duration(cfg.DelayMin))
}


`)
}

func TestNanosecond(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnitlessDuration, `package p

import "time"

const delay = 10 * time.Nanosecond

func Good() { time.Sleep(delay) }
`)
}

func TestSmallUnit(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleUnitlessDuration, `package p

import "time"

const parts = 100_000

const (
	second = time.Second
	pause  = time.Millisecond / 5000
)

func Good() {
	time.Sleep(time.Millisecond * 3 / parts)
	time.Sleep(pause)
}

func Bad() {
	time.Sleep(second)
	time.Sleep(500) // want "Sleep gets 500 nanoseconds"
	time.Sleep(parts / 1000) // want "Sleep gets 100 nanoseconds"
}
`)
}
