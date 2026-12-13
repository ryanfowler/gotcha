package positives

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"sync"
	"sync/atomic"
)

func unrelatedLocalAtomicLoadRace() int {
	var hits atomic.Int64
	ch := make(chan struct{})
	x := 0
	go func() {
		x = 1
		close(ch)
	}()
	_ = hits.Load()
	return x // want `x is read here and written`
}

func unrelatedLocalAtomicAddRace() int {
	var hits atomic.Int64
	var wg sync.WaitGroup
	x := 0
	wg.Go(func() { x = 1 })
	_ = hits.Add(1)
	return x // want `x is read here and written`
}

type fieldSyncObj struct {
	wg   sync.WaitGroup
	hits atomic.Int64
	x    int
}

func (o *fieldSyncObj) unrelatedFieldWGRace() int {
	ch := make(chan struct{})
	go func() {
		o.x = 1
		close(ch)
	}()
	o.wg.Wait()
	return o.x // want `o\.x is read here and written`
}

func (o *fieldSyncObj) unrelatedFieldAtomicRace() int {
	ch := make(chan struct{})
	go func() {
		o.x = 1
		close(ch)
	}()
	_ = o.hits.Load()
	return o.x // want `o\.x is read here and written`
}

func purePkgBase64Race(data []byte) int {
	x := 0
	ch := make(chan struct{})
	go func() {
		x = 1
		close(ch)
	}()
	_ = base64.StdEncoding.EncodeToString(data)
	return x // want `x is read here and written`
}

func purePkgSHA256Race(data []byte) int {
	x := 0
	ch := make(chan struct{})
	go func() {
		x = 1
		close(ch)
	}()
	_ = sha256.Sum256(data)
	return x // want `x is read here and written`
}

func purePkgURLRace(raw string) int {
	x := 0
	ch := make(chan struct{})
	go func() {
		x = 1
		close(ch)
	}()
	_, _ = url.Parse(raw)
	return x // want `x is read here and written`
}

func urlValuesConcurrentSetRace() {
	v := url.Values{}
	go func() { v.Set("a", "1") }()
	v.Set("b", "2") // want `v\[\.\.\.\] is written here and written`
}
