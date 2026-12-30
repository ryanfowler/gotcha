package textflow

import (
	"reflect"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// limitsText has the options of a validator that examine only the size of a text.
var limitsText = inspect.Words("min max len gt gte lt lte")

// TakesAnyText reports whether the tag of a field lets the request select each text.
func TakesAnyText(tag reflect.StructTag) bool {
	if IsSetByOther(tag) {
		return false
	}
	for _, key := range []string{"binding", "validate", "valid"} {
		for option := range strings.SplitSeq(tag.Get(key), ",") {
			if !permitsAnyText(strings.TrimSpace(option)) {
				return false
			}
		}
	}
	return true
}

// IsSetByOther reports whether the tag of a field shows that a request does not set the field.
func IsSetByOther(tag reflect.StructTag) bool {
	return tag.Get("json") == "-" || tag.Get("form") == "-" || tag.Get("query") == "-"
}

// permitsAnyText reports whether option, from the tag for a validator, does not examine the characters of a text.
func permitsAnyText(option string) bool {
	name, _, hasValue := strings.Cut(option, "=")
	return option == "" || option == "omitempty" || option == "omitnil" || strings.HasPrefix(option, "required") ||
		hasValue && slices.Contains(limitsText, name)
}
