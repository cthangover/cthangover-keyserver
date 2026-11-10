package ticket

import "strings"

// Scope masks are deliberately smaller than regex/SQL glob syntax: only * and
// ? have special meaning. Identifiers, file IDs and actual section names still
// use ValidSection, so a mask can never become a literal section or disk path.
func ValidScopes(scopes []string) bool {
	if len(scopes) == 0 || len(scopes) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if len(scope) == 0 || len(scope) > 64 || seen[scope] {
			return false
		}
		seen[scope] = true
		if !ValidSection(strings.ReplaceAll(strings.ReplaceAll(scope, "*", "a"), "?", "a")) {
			return false
		}
	}
	return true
}

// AllowsSection is used both before streaming and again inside the write
// transaction. Names are always concrete; even an admin cannot publish to '*'.
func (c Claims) AllowsSection(section string) bool {
	if !ValidSection(section) {
		return false
	}
	if c.Admin {
		return true
	}
	return MatchScopes(c.Sections, section)
}

func MatchScopes(scopes []string, section string) bool {
	if !ValidScopes(scopes) || !ValidSection(section) {
		return false
	}
	for _, scope := range scopes {
		if matchScope(scope, section) {
			return true
		}
	}
	return false
}

func matchScope(pattern, value string) bool {
	p, v, star, retry := 0, 0, -1, 0
	for v < len(value) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == value[v]) {
			p++
			v++
			continue
		}
		if p < len(pattern) && pattern[p] == '*' {
			star = p
			p++
			retry = v
			continue
		}
		if star < 0 {
			return false
		}
		retry++
		v = retry
		p = star + 1
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
