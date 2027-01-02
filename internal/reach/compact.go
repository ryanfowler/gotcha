package reach

import "reflect"

// Compact makes the summary smaller, without a change of its content. A run keeps the summaries of all packages until its end, and in a large
// program they need most of the memory. A summary has the same names many times, and the analysis and the cache make a new text for each of
// them. Its slices can also have unused capacity. No other goroutine can use the summary during the call.
func (s *Summary) Compact() {
	compactor{}.compact(reflect.ValueOf(s).Elem())
}

// A compactor has each different text of a summary one time.
type compactor map[string]string

// compact makes all equal texts in v the same one. It sets the exported fields only: the other ones are not a part of the content.
func (c compactor) compact(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		text := v.String()
		if first, known := c[text]; known {
			v.SetString(first)
		} else {
			c[text] = text
		}
	case reflect.Pointer:
		if !v.IsNil() {
			c.compact(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Field(i); field.CanSet() {
				c.compact(field)
			}
		}
	case reflect.Slice:
		if v.Len() < v.Cap() {
			exact := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
			reflect.Copy(exact, v)
			v.Set(exact)
		}
		for i := range v.Len() {
			c.compact(v.Index(i))
		}
	case reflect.Map:
		if v.Len() == 0 {
			return
		}
		exact := reflect.MakeMapWithSize(v.Type(), v.Len())
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		for entry := v.MapRange(); entry.Next(); {
			key.SetIterKey(entry)
			value.SetIterValue(entry)
			c.compact(key)
			c.compact(value)
			exact.SetMapIndex(key, value)
		}
		v.Set(exact)
	}
}
