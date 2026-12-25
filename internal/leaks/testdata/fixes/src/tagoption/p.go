package tagoption

type Fixed struct {
	Name string  `json:"name, omitempty"` // want "it has no effect; 3 fields"
	Age  *int    `json:"age,omitempty, string" db:"age, omitempty"`
	Kind string  `bson:"kind, omitempty" json:"kind , omitempty " yaml:"kind, flow"` // the kind
	Size float64 `json:"size,string,omitempty"`
}

type FixedInner struct {
	Inner struct {
		ID int `json:"id, omitzero"` // want "it has no effect"
	}
}

// NotFixedSet has one tag that is not clear, so the fix would not resolve the finding.
type NotFixedSet struct {
	Name string `json:"name, omitempty"` // want "it has no effect; 2 fields"
	Age  int    `json:"age,omitemtpy"`
}

type NotFixedName struct {
	Name string `json:"omitempty"` // want "has no comma"
}

type NotFixedCase struct {
	Name string `json:"name, OmitEmpty"` // want "it has no effect"
}

type Text string

// NotFixedString would get more quotation marks.
type NotFixedString struct {
	Kind Text `json:"kind, string"` // want "it has no effect"
}

// NotFixedInline can have a type that the encoder refuses.
type NotFixedInline struct {
	Name string `yaml:"name, inline"` // want "it has no effect"
}

type NotFixedXML struct {
	Name string `xml:",chardata, omitempty"` // want "it has no effect"
}

type NotFixedQuoted struct {
	Name string "json:\"name, omitempty\"" // want "it has no effect"
}

type NotFixedTwice struct {
	Name string `xjson:"name, omitempty" json:"name, omitempty"` // want "it has no effect"
}
