package traps

import "sync"

// The functions below do not return the same object each time, or a lock
// from an accessor protects the object.

type gauge struct {
	mu sync.Mutex
	n  int
}

var gauges = map[string]*gauge{}

var defaultGauge = &gauge{}

// newGauge returns a new object for each call.
func newGauge() *gauge { return &gauge{} }

func freshEachCall() int {
	go func() { newGauge().n++ }()
	return newGauge().n
}

// pick returns one of two objects.
func pick(other *gauge, useOther bool) *gauge {
	if useOther {
		return other
	}
	return defaultGauge
}

func twoObjects(g *gauge) int {
	go func() { pick(g, true).n++ }()
	return pick(g, false).n
}

type meter struct {
	cur *gauge
}

// current returns the pointer of a field that changes.
func (m *meter) current() *gauge { return m.cur }

func (m *meter) rotate() { m.cur = &gauge{} }

// rotate runs before the goroutine starts. The two calls of current can
// return different objects in another caller.
func fieldChanges(m *meter) int {
	g := m.current()
	m.rotate()
	go func() { g.n++ }()
	return m.current().n
}

// Two different receivers give two objects.
func twoReceivers(a, b *meterFixed) int {
	go func() { a.gauge().n++ }()
	return b.gauge().n
}

type meterFixed struct {
	g *gauge
}

func newMeterFixed() *meterFixed { return &meterFixed{g: &gauge{}} }

func (m *meterFixed) gauge() *gauge { return m.g }

// lock returns the mutex of the singleton.
func gaugeLock() *sync.Mutex { return &defaultGauge.mu }

func theGauge() *gauge { return defaultGauge }

func lockFromAccessor() int {
	go func() {
		gaugeLock().Lock()
		theGauge().n++
		gaugeLock().Unlock()
	}()
	gaugeLock().Lock()
	defer gaugeLock().Unlock()
	return theGauge().n
}

func lockInObject() int {
	go func() {
		theGauge().mu.Lock()
		theGauge().n++
		theGauge().mu.Unlock()
	}()
	theGauge().mu.Lock()
	defer theGauge().mu.Unlock()
	return theGauge().n
}

// byName returns an entry of a map.
func byName(name string) *gauge { return gauges[name] }

func mapEntries() int {
	go func() { byName("a").n++ }()
	return byName("b").n
}

// Another package can assign an exported variable.
var ExportedGauge = &gauge{}

func exportedGauge() *gauge { return ExportedGauge }

func otherPackageAssigns(change func()) int {
	old := exportedGauge()
	change()
	go func() { old.n++ }()
	return exportedGauge().n
}

// An init function replaces the object.
var initGauge = &gauge{}

func getInitGauge() *gauge { return initGauge }

func init() {
	old := getInitGauge()
	initGauge = &gauge{}
	go func() { old.n++ }()
	_ = getInitGauge().n
}

// A helper replaces the object through the address of the variable.
var swapGauge = &gauge{}

func getSwapGauge() *gauge { return swapGauge }

func replaceGauge(p **gauge) { *p = &gauge{} }

func assignedThroughPointer() int {
	old := getSwapGauge()
	replaceGauge(&swapGauge)
	go func() { old.n++ }()
	return getSwapGauge().n
}

// Another package can assign an exported field.
type openMeter struct {
	G *gauge
}

func newOpenMeter() *openMeter { return &openMeter{G: &gauge{}} }

func (m *openMeter) gauge() *gauge { return m.G }

func exportedField(m *openMeter, change func()) int {
	old := m.gauge()
	change()
	go func() { old.n++ }()
	return m.gauge().n
}
