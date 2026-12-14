package positives

import (
	"net/http"
	"sync"
)

// Functions register the handlers of http.DefaultServeMux. The handlers
// run at the same time, also if different functions register them.

var (
	pageViewsMu sync.Mutex
	pageViews   int
)

func registerCount() {
	http.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		pageViewsMu.Lock()
		pageViews++ // want `pageViews is written in the HTTP handler`
		pageViewsMu.Unlock()
	})
}

// The handler reads without the lock.
func registerShow() {
	http.HandleFunc("/show", func(w http.ResponseWriter, r *http.Request) {
		_ = pageViews
	})
}

func registerDefault() {
	registerCount()
	registerShow()
}
