package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOnceError checks the error of a sync.Once that later callers do not get.
func TestOnceError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOnceError, `package p

import (
	"errors"
	"os"
	"sync"
)

var (
	once   sync.Once
	shared *os.File
	failed error
)

func Bad() (*os.File, error) {
	var err error
	once.Do(func() { // want "the closure stores its error in a local variable at p.go:18, and it runs only one time; if it fails, the next caller of Bad gets a nil error"
		shared, err = os.Open("a")
	})
	return shared, err
}

func BadWork(path string) error {
	var err error
	once.Do(func() { // want "the next caller of BadWork gets a nil error"
		_, err = os.Stat("a")
		if err != nil {
			err = errors.Join(err)
		}
	})
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func login(user string) error { return nil }

func BadStep() error {
	var err error
	step := ""
	once.Do(func() { // want "the next caller of BadStep gets a nil error"
		step = "open"
		shared, err = os.Open("a")
	})
	if err != nil {
		println(step)
		return err
	}
	return login("a")
}

// GoodPrepare gives no value to its callers. The first caller handles the error.
func GoodPrepare(path string) (err error) {
	once.Do(func() {
		shared, err = os.Open(path)
	})
	return err
}

type cache struct {
	once sync.Once
	file *os.File
	err  error
}

func (c *cache) BadGet() (*os.File, error) {
	var err error
	c.once.Do(func() { // want "the next caller of BadGet gets a nil error"
		c.file, err = os.Open("a")
	})
	return c.file, err
}

func (c *cache) GoodGet() (*os.File, error) {
	c.once.Do(func() {
		c.file, c.err = os.Open("a")
	})
	return c.file, c.err
}

func GoodGlobal() (*os.File, error) {
	once.Do(func() {
		shared, failed = os.Open("a")
	})
	return shared, failed
}

func (c *cache) GoodNil() (*os.File, error) {
	var err error
	c.once.Do(func() {
		c.file, err = os.Open("a")
	})
	if c.file == nil {
		return nil, errors.New("no file")
	}
	return c.file, err
}

func (c *cache) GoodField() (*os.File, error) {
	var err error
	c.once.Do(func() {
		c.file, err = os.Open("a")
		c.err = err
	})
	if nil != c.err {
		return nil, c.err
	}
	return c.file, err
}

func GoodInit(path string) error {
	var err error
	once.Do(func() {
		shared, err = os.Open(path)
	})
	if shared == nil {
		return errors.New("not ready")
	}
	return err
}

func GoodDeferred() (file *os.File, err error) {
	defer func() {
		if shared == nil {
			err = errors.New("failed")
		}
	}()
	once.Do(func() {
		shared, err = os.Open("a")
	})
	return shared, err
}

// GoodClose does nothing the second time.
func (c *cache) GoodClose() error {
	var err error
	c.once.Do(func() { err = c.file.Close() })
	return err
}

func GoodFlag() (*os.File, error) {
	var err error
	ran := false
	once.Do(func() {
		ran = true
		shared, err = os.Open("a")
	})
	if !ran {
		return shared, failed
	}
	return shared, err
}

type otherCache cache

func (c *cache) BadConvertedType() (*os.File, error) {
	var err error
	c.once.Do(func() { // want "the closure stores its error in a local variable"
		(*otherCache)(c).file, err = os.Open("a")
	})
	return c.file, err
}

var (
	anonA struct{ file *os.File }
	anonB struct{ file *os.File }
)

func GoodDistinctAnonStructs() (*os.File, error) {
	var err error
	once.Do(func() {
		anonA.file, err = os.Open("a")
	})
	return anonB.file, err
}

func GoodFlagWork(path string) error {
	var err error
	ran := false
	once.Do(func() {
		_, err = os.Stat("a")
		ran = true
	})
	if ran {
		once = sync.Once{}
	}
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func newFile() (*os.File, error) { return &os.File{}, nil }

func GoodNeverFails() (*os.File, error) {
	var err error
	once.Do(func() { shared, err = newFile() })
	return shared, err
}

func GoodNew() (*cache, error) {
	var err error
	c := &cache{}
	c.once.Do(func() { c.file, err = os.Open("a") })
	return c, err
}

func GoodLocal(paths []string) error {
	var first sync.Once
	var err error
	for _, path := range paths {
		if e := os.Remove(path); e != nil {
			first.Do(func() { err = e })
		}
	}
	return err
}

func (c *cache) initFile() error {
	f, err := os.Open("a")
	if err != nil {
		return err
	}
	c.file = f
	return nil
}

func (c *cache) GoodHelperCheck() error {
	var err error
	c.once.Do(func() { err = c.initFile() })
	if err != nil {
		return err
	}
	if c.file == nil {
		return errors.New("not initialized")
	}
	return c.file.Sync()
}

func (c *cache) BadHelperReturn() (*os.File, error) {
	var err error
	c.once.Do(func() { err = c.initFile() }) // want "the next caller of BadHelperReturn gets a nil error"
	return c.file, err
}

func (c *cache) initFileIndirect() error { return c.initFile() }

func (c *cache) GoodHelperChain() error {
	var err error
	c.once.Do(func() { err = c.initFileIndirect() })
	if err != nil {
		return err
	}
	if c.file == nil {
		return errors.New("not initialized")
	}
	return c.file.Sync()
}

func (c *cache) initFileRecursive(n int) error {
	if n > 0 {
		return c.initFileRecursive(n - 1)
	}
	return c.initFile()
}

func (c *cache) GoodHelperRecursive() error {
	var err error
	c.once.Do(func() { err = c.initFileRecursive(1) })
	if err != nil {
		return err
	}
	if c.file == nil {
		return errors.New("not initialized")
	}
	return c.file.Sync()
}

func makeOtherCache() error {
	f, err := os.Open("a")
	if err != nil {
		return err
	}
	other := &cache{file: f}
	_ = other
	return nil
}

func (c *cache) GoodLocalAllocInHelper() (*os.File, error) {
	var err error
	c.once.Do(func() { err = makeOtherCache() })
	return c.file, err
}

func initShared() error {
	f, err := os.Open("a")
	if err != nil {
		return err
	}
	shared = f
	return nil
}

func GoodGlobalHelper() error {
	var err error
	once.Do(func() { err = initShared() })
	if err != nil {
		return err
	}
	if shared == nil {
		return errors.New("not ready")
	}
	return shared.Sync()
}
`)
}
