// Package schema holds VDB's rules for a Source schema that changed: what was
// added, dropped or changed between two reads, whether a table's kept changes
// let it be dropped or recreated, and which local changes conflict. Reading a
// schema and writing ALTER statements are the product's.
package schema

import (
	"sort"
	"strings"
)

// Compare returns the names that were added, dropped and changed between two
// reads of name -> fingerprint.
func Compare(old, cur map[string]string) (added, dropped, changed []string) {
	for n, f := range cur {
		if o, ok := old[n]; !ok {
			added = append(added, n)
		} else if o != f {
			changed = append(changed, n)
		}
	}
	for n := range old {
		if _, ok := cur[n]; !ok {
			dropped = append(dropped, n)
		}
	}
	sort.Strings(added)
	sort.Strings(dropped)
	sort.Strings(changed)
	return added, dropped, changed
}

// RenameCandidate reports whether a pass can hold a rename: exactly one table
// gone and one new. The product proves it from the two definitions.
func RenameCandidate(added, dropped []string) bool { return len(added) == 1 && len(dropped) == 1 }

// Replaceable reports whether a table may be dropped or recreated outright:
// VDB keeps no row of it and no local change to it. Otherwise a dropped table
// is kept detached, and a changed one is altered in place.
func Replaceable(keptRows uint64, localChanges int) bool { return keptRows == 0 && localChanges == 0 }

// Parts are a table's columns and indexes: lower-case name -> definition.
type Parts struct {
	Columns, Indexes map[string]string
}

// Op is one change to apply to a table.
type Op int

const (
	AddColumn Op = iota
	ModifyColumn
	DropColumn
	AddIndex
	DropIndex
)

// Step is one Op on a column or index; Definition is set for Add and Modify.
type Step struct {
	Op         Op
	Name       string
	Definition string
}

// Alter returns the steps that turn old into cur, the local changes that
// conflict and are removed first, and a description. local names the columns
// and indexes clients added or changed.
func Alter(old, cur Parts, local []string) (steps []Step, removed []string, desc string) {
	mine := map[string]bool{}
	for _, n := range local {
		mine[strings.ToLower(n)] = true
	}
	var words []string
	for _, name := range keys(cur.Columns) {
		line := cur.Columns[name]
		if o, ok := old.Columns[name]; !ok {
			if mine[name] {
				steps = append(steps, Step{Op: DropColumn, Name: name})
				removed = append(removed, "local column "+name)
			}
			steps = append(steps, Step{Op: AddColumn, Name: name, Definition: line})
			words = append(words, "column "+name+" added")
		} else if o != line {
			steps = append(steps, Step{Op: ModifyColumn, Name: name, Definition: line})
			words = append(words, "column "+name+" changed")
		}
	}
	for _, name := range keys(old.Columns) {
		if _, ok := cur.Columns[name]; !ok {
			steps = append(steps, Step{Op: DropColumn, Name: name})
			words = append(words, "column "+name+" dropped")
		}
	}
	for _, name := range keys(cur.Indexes) {
		line := cur.Indexes[name]
		if o, ok := old.Indexes[name]; !ok || o != line {
			if ok || mine[name] {
				steps = append(steps, Step{Op: DropIndex, Name: name})
				if mine[name] && !ok {
					removed = append(removed, "local index "+name)
				}
			}
			steps = append(steps, Step{Op: AddIndex, Name: name, Definition: line})
			words = append(words, "index "+name+" changed")
		}
	}
	for _, name := range keys(old.Indexes) {
		if _, ok := cur.Indexes[name]; !ok {
			steps = append(steps, Step{Op: DropIndex, Name: name})
			words = append(words, "index "+name+" dropped")
		}
	}
	sort.Strings(words)
	return steps, removed, strings.Join(words, "; ")
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
