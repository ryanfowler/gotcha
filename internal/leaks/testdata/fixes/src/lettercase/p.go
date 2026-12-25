package lettercase

import (
	"net/http"
	"strings"
	"unicode"
)

const admin = "Admin"

func Fixed(role, method string, letter rune, r *http.Response) []string {
	if strings.ToLower(role) == "Admin" || "Owner" != strings.ToLower(role) { // want "use \"admin\"" "use \"owner\""
		return nil
	}
	switch strings.ToUpper(method) {
	case "get", "POST": // want "use \"GET\""
		return nil
	}
	if strings.HasPrefix(strings.ToLower(role), "Bearer ") || unicode.ToLower(letter) == 'Y' { // want "use \"bearer \"" "use 'y'"
		return nil
	}
	return r.Header["x-request-id"] // want "use \"X-Request-Id\""
}

func NotFixed(role, method string) bool {
	if strings.ToLower(role) == admin { // want "use \"admin\""
		return true
	}
	if strings.ToLower(role) == `Admin` { // want "use \"admin\""
		return true
	}
	switch strings.ToUpper(method) {
	case "get": // want "use \"GET\""
		return true
	case "Get": // want "use \"GET\""
		return true
	}
	return false
}
