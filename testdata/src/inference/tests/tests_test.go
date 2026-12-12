package tests

// The file imports nothing, so that the fixture loads fast.

var sharedCounter = &Counter{}

func PeekForTest() bool {
	return sharedCounter.n != 0 // want `field Counter.n is read without holding Counter.mu`
}
