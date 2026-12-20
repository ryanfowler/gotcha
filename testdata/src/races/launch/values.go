package launch

// Integer constant comparisons: true branch fires, false branch stays silent.
func IntTrueBranch() int {
	var n int
	mode := 2
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func IntFalseBranch() int {
	var n int
	mode := 0
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	return n
}

// String constant comparisons.
func StringTrueBranch() int {
	var n int
	kind := "async"
	go func() {
		if kind == "async" {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func StringFalseBranch() int {
	var n int
	kind := "sync"
	go func() {
		if kind == "async" {
			n = 1
		}
	}()
	return n
}

// Two-sided parameter comparisons.
func rangeWorker(lo, hi int, dst *int) {
	if lo < hi {
		*dst = 1
	}
}

func TwoSidedTrue() int {
	var n int
	go rangeWorker(0, 10, &n)
	return n // want `n is read here and written`
}

func TwoSidedFalse() int {
	var n int
	go rangeWorker(10, 5, &n)
	return n
}

// Constant len(s) checks on slices, strings, and nil.
func lenWorker(s []int, dst *int) {
	if len(s) > 0 {
		*dst = 1
	}
}

func LenNonEmptySlice() int {
	var n int
	s := make([]int, 3)
	go lenWorker(s, &n)
	return n // want `n is read here and written`
}

func LenNilSlice() int {
	var n int
	var s []int
	go lenWorker(s, &n)
	return n
}

func LenEmptySlice() int {
	var n int
	s := make([]int, 0)
	go lenWorker(s, &n)
	return n
}

func LenSubsliceNonEmpty() int {
	var n int
	s := make([]int, 4)
	go lenWorker(s[1:3], &n)
	return n // want `n is read here and written`
}

func LenSubsliceEmpty() int {
	var n int
	s := make([]int, 4)
	go lenWorker(s[2:2], &n)
	return n
}

// Merged paths (phi): when all branches satisfy or falsify the predicate,
// launchGuard decides it; when captured branches disagree, it stays silent.
func phiWorker(mode int, dst *int) {
	if mode > 0 {
		*dst = 1
	}
}

func PhiAllTrue(cond bool) int {
	var n int
	mode := 1
	if cond {
		mode = 2
	}
	go phiWorker(mode, &n)
	return n // want `n is read here and written`
}

func PhiDisagreeParam(cond bool) int {
	var n int
	mode := 0
	if cond {
		mode = 2
	}
	go phiWorker(mode, &n)
	return n // want `n is read here and written`
}

func PhiDisagreeCaptured(cond bool) int {
	var n int
	mode := 0
	if cond {
		mode = 2
	}
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	return n
}

func PhiAllTrueCaptured(cond bool) int {
	var n int
	mode := 1
	if cond {
		mode = 2
	}
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func PhiAllFalse(cond bool) int {
	var n int
	mode := -1
	if cond {
		mode = 0
	}
	go phiWorker(mode, &n)
	return n
}

// Fresh struct with uninitialized int/string fields (zero-valued).
type intCfg struct {
	limit int
	tag   string
}

func ZeroIntFieldTrue() int {
	var n int
	cfg := &intCfg{}
	go func() {
		if cfg.limit == 0 && cfg.tag == "" {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func ZeroIntFieldFalse() int {
	var n int
	cfg := &intCfg{}
	go func() {
		if cfg.limit > 0 {
			n = 1
		}
	}()
	return n
}

// Multi-hop private single-caller chain.
func hop2(mode int, dst *int) {
	go phiWorker(mode, dst)
}

func hop1(mode int, dst *int) {
	hop2(mode, dst)
}

func MultiHopCallerTrue() int {
	var n int
	hop1(5, &n)
	return n // want `n is read here and written`
}

func hopFalse2(mode int, dst *int) {
	go phiWorker(mode, dst)
}

func hopFalse1(mode int, dst *int) {
	hopFalse2(mode, dst)
}

func MultiHopCallerFalse() int {
	var n int
	hopFalse1(0, &n)
	return n
}

// Per-iteration captured variables in loops.
func LoopCapturedFalse(k int) int {
	var n int
	for range k {
		mode := false
		go func() {
			if mode {
				go func() { n = 1 }()
			}
		}()
	}
	return n
}

func LoopCapturedTrue(k int) int {
	var n int
	for range k {
		mode := true
		go func() {
			if mode {
				n = 1
			}
		}()
	}
	return n // want `n is read here and written`
}

// Reassignment after start must stay conservative (silent).
func ReassignedAfterStart() int {
	var n int
	mode := 1
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	mode = 0 // want `mode is written here and read`
	return n
}

// Multi-store with no dominating store includes zero value (0 > 0 is false -> disagrees -> silent).
func MultiStoreNoDom(cond bool) int {
	var n int
	var mode int
	if cond {
		mode = 2
	}
	go func() {
		if mode > 0 {
			n = 1
		}
	}()
	return n
}

// Floats and additional operators (<=, >=, !=).
func FloatTrue() int {
	var n int
	rate := 1.5
	go func() {
		if rate >= 1.0 && rate <= 2.0 && rate != 0.0 {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func FloatFalse() int {
	var n int
	rate := 0.5
	go func() {
		if rate >= 1.0 {
			n = 1
		}
	}()
	return n
}

// Slice literals, strings, arrays, nil maps, and nil channels in len(...).
func LenSliceLiteralNonEmpty() int {
	var n int
	s := []int{1, 2}
	go func() {
		if len(s) > 0 {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}

func LenSliceLiteralEmpty() int {
	var n int
	go lenWorker([]int{}, &n)
	return n
}

func LenStringArrayNilMapChan() int {
	var n int
	str := "abc"
	var arr [3]int
	var m map[string]int
	var ch chan int
	go func() {
		if len(str) == 3 && len(arr) == 3 && len(m) == 0 && len(ch) == 0 {
			n = 1
		}
	}()
	return n // want `n is read here and written`
}
