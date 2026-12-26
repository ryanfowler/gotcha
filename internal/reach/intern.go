package reach

// symID is a compact 32-bit identifier for a string (function ID, root type, or
// field path) interned inside a Program. The zero value represents "".
type symID uint32

type interner struct {
	toID   map[string]symID
	toName []string
}

func newInterner() interner {
	return interner{
		toID:   make(map[string]symID),
		toName: []string{""},
	}
}

func (in *interner) id(s string) symID {
	if s == "" {
		return 0
	}
	if id, ok := in.toID[s]; ok {
		return id
	}
	id := symID(len(in.toName))
	in.toID[s] = id
	in.toName = append(in.toName, s)
	return id
}

func (in *interner) lookup(s string) (symID, bool) {
	if s == "" {
		return 0, true
	}
	id, ok := in.toID[s]
	return id, ok
}

func (in *interner) str(id symID) string {
	if int(id) >= len(in.toName) {
		return ""
	}
	return in.toName[id]
}
