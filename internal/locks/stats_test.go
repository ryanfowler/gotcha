package locks

import (
	"go/token"
	"go/types"
	"testing"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func TestRelativePath(t *testing.T) {
	for _, tc := range []struct{ base, lock, want string }{
		{"", "mu", "mu"},
		{"", "inner.mu", "inner.mu"},
		{"inner", "mu", "^mu"},
		{"inner", "inner.mu", "mu"},
		{"a.b", "mu", "^^mu"},
		{"a.b", "a.mu", "^mu"},
		{"a.b", "a.c.mu", "^c.mu"},
		{"", "", ""},
	} {
		if got := relativePath(tc.base, tc.lock); got != tc.want {
			t.Errorf("relativePath(%q, %q) = %q, want %q", tc.base, tc.lock, got, tc.want)
		}
	}
}

// named returns the type pkg.name with the given underlying type.
func named(pkg, name string, underlying types.Type) types.Type {
	p := types.NewPackage(pkg, pkg[len(pkg)-len(lastElem(pkg)):])
	obj := types.NewTypeName(token.NoPos, p, name, nil)
	return types.NewNamed(obj, underlying, nil)
}

func lastElem(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

func TestTypePredicates(t *testing.T) {
	empty := types.NewStruct(nil, nil)
	mutex := named("sync", "Mutex", empty)
	rwmutex := named("sync", "RWMutex", empty)
	intT := types.Typ[types.Int]
	withMutex := types.NewStruct([]*types.Var{
		types.NewField(token.NoPos, nil, "mu", mutex, false),
		types.NewField(token.NoPos, nil, "n", intT, false),
	}, nil)
	withPtrMutex := types.NewStruct([]*types.Var{
		types.NewField(token.NoPos, nil, "mu", types.NewPointer(rwmutex), false),
	}, nil)
	plain := types.NewStruct([]*types.Var{types.NewField(token.NoPos, nil, "n", intT, false)}, nil)

	sync := []types.Type{
		mutex, rwmutex,
		named("sync", "Once", empty), named("sync", "WaitGroup", empty),
		named("sync", "Cond", empty), named("sync", "Map", empty),
		named("sync/atomic", "Int64", empty), named("sync/atomic", "Bool", empty),
		types.NewPointer(mutex),
		types.NewArray(mutex, 4),
	}
	for _, typ := range sync {
		if !engine.IsSyncPrimitive(typ) {
			t.Errorf("engine.IsSyncPrimitive(%s) = false", typ)
		}
	}
	recPtrObj := types.NewTypeName(token.NoPos, types.NewPackage("example.com/p", "p"), "RecPtr", nil)
	recPtr := types.NewNamed(recPtrObj, nil, nil)
	recPtr.SetUnderlying(types.NewPointer(recPtr))

	notSync := []types.Type{
		intT, plain, types.NewSlice(intT),
		// The field can get another channel.
		types.NewChan(types.SendRecv, intT),
		// A container of safe elements is not safe to change itself.
		types.NewSlice(mutex),
		types.NewMap(types.Typ[types.String], types.NewChan(types.SendRecv, intT)),
		named("example.com/sync", "Mutex", empty),
		named("sync", "Locker", types.NewInterfaceType(nil, nil)),
		recPtr,
	}
	for _, typ := range notSync {
		if engine.IsSyncPrimitive(typ) {
			t.Errorf("engine.IsSyncPrimitive(%s) = true", typ)
		}
	}

	if !engine.HasMutexField(withMutex) || !engine.HasMutexField(withPtrMutex) || engine.HasMutexField(plain) {
		t.Error("hasMutexField gives a wrong answer")
	}
	if !engine.IsSelfLocking(named("example.com/p", "T", withMutex)) || engine.IsSelfLocking(types.NewPointer(withMutex)) {
		t.Error("isSelfLocking must accept struct values only")
	}
}

func TestCompareGuards(t *testing.T) {
	local, global := guardID{name: "mu"}, guardID{global: true, name: "a.mu"}
	if compareGuards(local, global) >= 0 || compareGuards(global, local) <= 0 {
		t.Error("a struct-relative guard sorts before a global guard")
	}
	if compareGuards(local, local) != 0 || compareGuards(guardID{name: "a"}, guardID{name: "b"}) >= 0 {
		t.Error("guards with the same origin sort by name")
	}
}
