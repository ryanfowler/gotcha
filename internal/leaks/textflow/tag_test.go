package textflow

import "testing"

func TestPermitsAnyText(t *testing.T) {
	for option, want := range map[string]bool{
		"": true, "required": true, "required_with=Name": true, "omitempty": true, "min=1": true, "lte=20": true,
		"uuid": false, "oneof=a b": false, "minimum=3": false, "max": false,
	} {
		if got := permitsAnyText(option); got != want {
			t.Errorf("permitsAnyText(%q) = %v, want %v", option, got, want)
		}
	}
}
