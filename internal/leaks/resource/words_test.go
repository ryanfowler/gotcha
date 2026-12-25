package resource

import (
	"strings"
	"testing"
)

// TestNames gives each function names that it accepts and names that it refuses.
func TestNames(t *testing.T) {
	for _, test := range []struct {
		name     string
		accepts  func(string) bool
		yes, not string
	}{
		{"takesInput", takesInput, "InContext", "Insert In Into"},
		{"makesKey", makesKey, "newSessionKey GenerateIV createTokenPair", "newKeyboard readKey new"},
		{"isStopSignal", isStopSignal, "stop done doneCh quit_chan CLOSED stopC workerQuitCh", "stopc stopc2 doner workerDone events WorkCh"},
		{"sendsPackets", sendsPackets, "udp udp6 ip ip4:icmp ip:1 unixgram", "tcp ip: ip4:10.0.0.1 udp:1 unix"},
		{"workDone", workDone.Matches, "done allDone_ch closedSignal", "stop doneAll"},
	} {
		for name := range strings.FieldsSeq(test.yes) {
			if !test.accepts(name) {
				t.Errorf("%s(%q) = false, want true", test.name, name)
			}
		}
		for name := range strings.FieldsSeq(test.not) {
			if test.accepts(name) {
				t.Errorf("%s(%q) = true, want false", test.name, name)
			}
		}
	}
}
