// Package privileges holds VDB's rules for which Source privileges carry over,
// to which databases, and what differs between two sets of accounts. A wrong
// copy is a data exposure, so the rules exist once. Reading a server's grant
// tables and writing SQL are the product's.
package privileges

import (
	"regexp"
	"strings"
)

// Atom is one privilege on one object: a database (Table "*"), a table, a
// column of a table, or a routine (Routine set to "PROCEDURE" or "FUNCTION").
type Atom struct {
	Priv    string
	DB      string
	Table   string
	Col     string
	Routine string
}

// Principal names an account or role. A product treats it as it likes; here
// the name is opaque.
type Principal struct {
	User string
	Host string
}

// String renders 'user'@'host'.
func (p Principal) String() string { return quoteName(p.User) + "@" + quoteName(p.Host) }

func quoteName(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", "''") + "'"
}

// Copied lists the privileges that carry over. Everything else (WITH GRANT
// OPTION, administrative and dynamic privileges) is dropped.
var Copied = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX", "REFERENCES",
	"CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "EXECUTE", "TRIGGER",
	"CREATE TEMPORARY TABLES", "LOCK TABLES"}

var copied = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range Copied {
		m[p] = true
	}
	return m
}()

// Allowed reports whether a privilege carries over.
func Allowed(p string) bool { return copied[strings.ToUpper(strings.TrimSpace(p))] }

// dbLevelOnly privileges exist only at database level or above.
var dbLevelOnly = map[string]bool{"CREATE TEMPORARY TABLES": true, "LOCK TABLES": true, "CREATE ROUTINE": true}

// tableLevel privileges can be granted on a table.
var tableLevel = map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "CREATE": true, "DROP": true,
	"ALTER": true, "INDEX": true, "REFERENCES": true, "CREATE VIEW": true, "SHOW VIEW": true, "TRIGGER": true}

// routineLevel privileges can be granted on a routine.
var routineLevel = map[string]bool{"EXECUTE": true, "ALTER ROUTINE": true}

// own is VDB's own schema: never granted on. A server's system schemas are
// left out of exposed by the product.
const own = "vdb"

// Mirror maps a Source account's privileges to those the server must hold:
// only copied privileges, at the levels where they exist, with *.* and
// wildcard database grants mapped to each exposed database they match.
func Mirror(atoms map[Atom]bool, exposed []string) map[Atom]bool {
	out := map[Atom]bool{}
	for a := range atoms {
		if !Allowed(a.Priv) {
			continue
		}
		p := strings.ToUpper(a.Priv)
		switch {
		case a.Routine != "":
			if !routineLevel[p] {
				continue
			}
		case a.Table != "*":
			if !tableLevel[p] {
				continue
			}
		}
		for _, db := range expandDB(a.DB, exposed) {
			b := a
			b.Priv, b.DB = p, db
			if a.DB == "*" {
				b.Table = "*"
			}
			out[b] = true
		}
	}
	return out
}

// expandDB maps a Source database name, pattern or * to exposed databases.
func expandDB(db string, exposed []string) []string {
	var out []string
	switch {
	case db == "*":
		for _, d := range exposed {
			if !strings.EqualFold(d, own) {
				out = append(out, d)
			}
		}
	case strings.ContainsAny(db, "%_"):
		re := pattern(db)
		for _, d := range exposed {
			if !strings.EqualFold(d, own) && re.MatchString(d) {
				out = append(out, d)
			}
		}
		// An escaped name without wildcards may still name one database.
		plain := strings.NewReplacer(`\_`, "_", `\%`, "%").Replace(db)
		if plain != db {
			for _, d := range exposed {
				if d == plain && !contains(out, d) {
					out = append(out, d)
				}
			}
		}
	default:
		for _, d := range exposed {
			if d == db && !strings.EqualFold(d, own) {
				out = append(out, d)
			}
		}
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// pattern turns a MySQL database pattern (% and _, \ escapes) into a regexp.
func pattern(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p):
			i++
			b.WriteString(regexp.QuoteMeta(string(p[i])))
		case c == '%':
			b.WriteString(".*")
		case c == '_':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
