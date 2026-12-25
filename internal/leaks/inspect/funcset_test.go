package inspect

import (
	"go/token"
	"go/types"
	"testing"
)

func TestFuncSet(t *testing.T) {
	set := NewFuncSet(map[string]string{
		"os io/ioutil": "Open ReadFile",
		"(*example.com/web/v*.Context) (example.com/web/v*.Context)": "JSON Bind*",
		"example.com/web/v*": "New",
		"example.com/log/v2": "Print",
		"(*os.File)":         "*",
	})
	for name, want := range map[string]bool{
		"os.Open":                               true,
		"io/ioutil.ReadFile":                    true,
		"io.Open":                               false,
		"os.OpenFile":                           false,
		"(*os.File).Open":                       true,
		"(os.File).Open":                        false,
		"Open":                                  false,
		"":                                      false,
		"(*example.com/web.Context).JSON":       true,
		"(example.com/web/v12.Context).JSON":    true,
		"(*example.com/web/v3.Context).Bind":    true,
		"(*example.com/web/v3.Context).BindXML": true,
		"(*example.com/web/v3.Context).New":     false,
		"(*example.com/web/v.Context).JSON":     false,
		"(*example.com/web/v3x.Context).JSON":   false,
		"(*example.com/web/x.Context).JSON":     false,
		"(*example.com/web/v3/x.Context).JSON":  false,
		"example.com/web.New":                   true,
		"example.com/web/v2.New":                true,
		"example.com/webv2.New":                 false,
		"example.com/log/v2.Print":              true,
		"example.com/log.Print":                 false,
	} {
		if got := set.Has(name); got != want {
			t.Errorf("Has(%q) = %v, want %v", name, got, want)
		}
	}

	open := func(path string) *types.Func {
		return types.NewFunc(token.NoPos, types.NewPackage(path, "p"), "Open", types.NewSignatureType(nil, nil, nil, nil, nil, false))
	}
	if !set.HasFunc(open("os")) || set.HasFunc(open("io")) || set.HasFunc(nil) {
		t.Error("HasFunc does not give the same result as Has")
	}
}
