// Package privileges — diff.go: what differs between two sets of accounts.
package privileges

import "sort"

// Account is one account (or role) with its direct privileges.
type Account struct {
	Principal
	Method       string // the login method or plug-in name, as read
	RequireSSL   bool
	Locked       bool
	Role         bool // a role (no login) granted to accounts
	Atoms        map[Atom]bool
	Roles        []Principal
	DefaultRoles []Principal
}

// Kind is what a Change does.
type Kind int

const (
	CreateAccount Kind = iota
	SetMethod
	SetRequireSSL
	SetLocked
	Revoke
	Grant
	RevokeRoles
	GrantRoles
	SetDefaultRoles
	DropAccount
)

// Change is one difference to apply.
type Change struct {
	Kind    Kind
	Account Principal
	Want    *Account    // nil for DropAccount
	Atoms   []Atom      // Revoke, Grant
	Roles   []Principal // RevokeRoles, GrantRoles, SetDefaultRoles
}

// Options are what differs between servers.
type Options struct {
	// SameMethod reports whether an existing account's method already serves
	// the wanted account.
	SameMethod func(have, want *Account) bool
	// Keep reports whether an account the server holds and the Source does
	// not is left alone.
	Keep func(Principal) bool
}

// SortedAtoms returns a set of atoms in a fixed order.
func SortedAtoms(m map[Atom]bool) []Atom {
	out := make([]Atom, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.DB != y.DB {
			return x.DB < y.DB
		}
		if x.Table != y.Table {
			return x.Table < y.Table
		}
		if x.Routine != y.Routine {
			return x.Routine < y.Routine
		}
		if x.Priv != y.Priv {
			return x.Priv < y.Priv
		}
		return x.Col < y.Col
	})
	return out
}

// Sorted sorts principals by name and returns them.
func Sorted(ps []Principal) []Principal {
	sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
	return ps
}

func set(ps []Principal) map[Principal]bool {
	m := map[Principal]bool{}
	for _, p := range ps {
		m[p] = true
	}
	return m
}

func minus(a, b map[Principal]bool) []Principal {
	var out []Principal
	for p := range a {
		if !b[p] {
			out = append(out, p)
		}
	}
	return Sorted(out)
}

// Diff returns the changes, in the order to apply them, that turn have into
// want. Accounts are created before privileges, roles before the grants of
// roles, and dropped accounts last.
func Diff(want, have map[Principal]*Account, o Options) []Change {
	var keys []Principal
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		// Roles first, so granting a role finds it.
		if want[keys[i]].Role != want[keys[j]].Role {
			return want[keys[i]].Role
		}
		return keys[i].String() < keys[j].String()
	})
	var create, alter, grant, roles, drop []Change
	for _, k := range keys {
		w, h := want[k], have[k]
		if h == nil {
			create = append(create, Change{Kind: CreateAccount, Account: k, Want: w})
			h = &Account{Principal: k, Atoms: map[Atom]bool{}}
		} else {
			if !o.SameMethod(h, w) {
				alter = append(alter, Change{Kind: SetMethod, Account: k, Want: w})
			}
			if h.RequireSSL != w.RequireSSL {
				alter = append(alter, Change{Kind: SetRequireSSL, Account: k, Want: w})
			}
			if h.Locked != w.Locked {
				alter = append(alter, Change{Kind: SetLocked, Account: k, Want: w})
			}
		}
		var add, del []Atom
		for _, a := range SortedAtoms(w.Atoms) {
			if !h.Atoms[a] {
				add = append(add, a)
			}
		}
		for _, a := range SortedAtoms(h.Atoms) {
			if !w.Atoms[a] {
				del = append(del, a)
			}
		}
		if len(del) > 0 {
			grant = append(grant, Change{Kind: Revoke, Account: k, Want: w, Atoms: del})
		}
		if len(add) > 0 {
			grant = append(grant, Change{Kind: Grant, Account: k, Want: w, Atoms: add})
		}
		wr, hr := set(w.Roles), set(h.Roles)
		if rdel := minus(hr, wr); len(rdel) > 0 {
			roles = append(roles, Change{Kind: RevokeRoles, Account: k, Want: w, Roles: rdel})
		}
		if radd := minus(wr, hr); len(radd) > 0 {
			roles = append(roles, Change{Kind: GrantRoles, Account: k, Want: w, Roles: radd})
		}
		wd, hd := set(w.DefaultRoles), set(h.DefaultRoles)
		if len(minus(wd, hd)) > 0 || len(minus(hd, wd)) > 0 {
			roles = append(roles, Change{Kind: SetDefaultRoles, Account: k, Want: w, Roles: Sorted(append([]Principal(nil), w.DefaultRoles...))})
		}
	}
	var gone []Principal
	for k := range have {
		if want[k] == nil && !o.Keep(k) {
			gone = append(gone, k)
		}
	}
	for _, k := range Sorted(gone) {
		drop = append(drop, Change{Kind: DropAccount, Account: k})
	}
	out := append(create, alter...)
	out = append(out, grant...)
	out = append(out, roles...)
	return append(out, drop...)
}
