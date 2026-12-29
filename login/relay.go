// Package login is the login relay (implementation plan doc 11 §2, product
// doc 11 §2): the Source decides every login. One Login per login connection
// runs the state machine start → challenged → (need_password) → done, and any
// state → closed on abort. The password, when the Source asks for it, is sent
// over TLS, or without TLS encrypted with the Source's public key, and wiped.
package login

import (
	"crypto/tls"
	"sync/atomic"
	"time"

	"github.com/virtual-db/vdb-mysql-daemon/handshake"
)

// Account is the account the Source authenticated.
type Account struct {
	Name       string // 'user'@'host'
	User, Host string
	RequireSSL bool
}

// Relay opens Login sessions to the Source.
type Relay struct {
	Addr string
	TLS  *tls.Config
	// RequireTLS refuses a Source without TLS.
	RequireTLS bool
	Timeout    time.Duration
	// Success does what follows a login, on the still open connection to the
	// Source: reading who logged in and making sure the account exists. method
	// is the account's login method. An error refuses the login.
	Success func(conn *handshake.Conn, method string) (Account, error)
	// Methods are login methods beyond the two both servers have, by name:
	// each turns the client's password into the packet the Source expects.
	// The packet must be safe to send without TLS.
	Methods map[string]func(password, nonce []byte) []byte
	// PasswordMethods are login methods, by name, that take the password
	// itself, with the byte that asks for the Source's public key when there is
	// no TLS.
	PasswordMethods map[string]byte

	Accepted, Refused, PasswordAsked atomic.Int64
}

// State is a login's state.
type State int

const (
	Start State = iota
	Challenged
	NeedPassword
	Done
	Closed
)

// Result is a login step's outcome.
type Result struct {
	Accepted       bool
	PasswordNeeded bool
	Account        string // 'user'@'host'
	User, Host     string
	RequireSSL     bool
	Code           uint16
	Message        string
}

// Login is one login attempt. Used by one goroutine.
type Login struct {
	r         *Relay
	state     State
	conn      *handshake.Conn
	user      string
	host      string
	method    string // the method the plug-in speaks to the client
	srcMethod string // the Source account's method
	nonce     []byte
	pending   string
	pendNonce []byte
}

// New starts a login.
func (r *Relay) New() *Login { return &Login{r: r} }

func refused(err error) Result {
	if d, ok := err.(*handshake.Deny); ok {
		return Result{Code: d.Code, Message: d.Msg}
	}
	return Result{Code: 1045, Message: err.Error()}
}

// Begin dials the Source and learns the account's method and
// challenge. It returns the challenge to send to the client.
func (l *Login) Begin(user, host, method string) ([]byte, Result) {
	if l.state != Start {
		return nil, Result{Code: 1045, Message: "login out of order"}
	}
	c, err := handshake.Dial(l.r.Addr, l.r.TLS, l.r.RequireTLS, l.r.Timeout)
	if err != nil {
		l.state = Closed
		l.r.Refused.Add(1)
		return nil, refused(err)
	}
	l.conn, l.user, l.host, l.method = c, user, host, method
	m, nonce, err := c.Probe(user)
	if err != nil {
		l.Abort()
		l.r.Refused.Add(1)
		return nil, refused(err)
	}
	l.srcMethod, l.nonce = m, nonce
	l.state = Challenged
	if nonce == nil {
		// Methods without a 20-byte challenge cannot be relayed; the client
		// still needs one to answer.
		nonce = make([]byte, 20)
	}
	return nonce, Result{}
}

// Answer forwards the client's answer to the Source's challenge.
func (l *Login) Answer(ans []byte) Result {
	if l.state != Challenged {
		return Result{Code: 1045, Message: "login out of order"}
	}
	if l.srcMethod != l.method || l.nonce == nil {
		// The client answered for another method than the Source account
		// uses; the Source needs the password (doc 11 §2.3).
		l.pending, l.pendNonce = l.srcMethod, l.nonce
		l.state = NeedPassword
		l.r.PasswordAsked.Add(1)
		return Result{PasswordNeeded: true}
	}
	step, m, n, err := l.conn.Send(ans)
	return l.after(step, m, n, err)
}

func (l *Login) after(step handshake.Step, m string, n []byte, err error) Result {
	if err != nil {
		l.Abort()
		l.r.Refused.Add(1)
		return refused(err)
	}
	switch step {
	case handshake.OK:
		return l.success()
	case handshake.FullAuth:
		l.pending = "sha2-full"
	case handshake.Switch:
		l.pending, l.pendNonce, l.srcMethod = m, n, m
	}
	l.state = NeedPassword
	l.r.PasswordAsked.Add(1)
	return Result{PasswordNeeded: true}
}

// Password completes what the Source asked for. pw is wiped before return.
func (l *Login) Password(pw []byte) Result {
	defer handshake.Wipe(pw)
	if l.state != NeedPassword {
		return Result{Code: 1045, Message: "login out of order"}
	}
	var out []byte
	var err error
	switch l.pending {
	case "sha2-full":
		out, err = l.conn.SealPassword(pw, l.nonce, handshake.Sha2KeyRequest)
	case handshake.Native:
		out = handshake.ScrambleNative(pw, l.pendNonce)
	case handshake.Sha2:
		out = handshake.ScrambleSha2(pw, l.pendNonce)
	default:
		if req, ok := l.r.PasswordMethods[l.pending]; ok {
			out, err = l.conn.SealPassword(pw, l.pendNonce, req)
			break
		}
		if f := l.r.Methods[l.pending]; f != nil {
			out = f(pw, l.pendNonce)
			break
		}
		l.Abort()
		l.r.Refused.Add(1)
		return Result{Code: 1045, Message: "the Source account uses the " + l.pending + " login method, which VDB does not support"}
	}
	if err != nil {
		l.Abort()
		l.r.Refused.Add(1)
		return refused(err)
	}
	pending, nonce := l.pending, l.pendNonce
	l.pending = ""
	step, m, n, err := l.conn.Send(out)
	handshake.Wipe(out)
	if err == nil && step == handshake.FullAuth && pending == handshake.Sha2 {
		// Switched to caching_sha2 and its cache is cold: send the password itself.
		if out, err = l.conn.SealPassword(pw, nonce, handshake.Sha2KeyRequest); err == nil {
			step, m, n, err = l.conn.Send(out)
			handshake.Wipe(out)
		}
	}
	if err == nil && step != handshake.OK {
		l.Abort()
		l.r.Refused.Add(1)
		return Result{Code: 1045, Message: "the Source asked for the password twice"}
	}
	return l.after(step, m, n, err)
}

// success asks the product to complete the login and closes the Source
// connection.
func (l *Login) success() Result {
	defer l.Abort()
	acct, err := l.r.Success(l.conn, l.srcMethod)
	if err != nil {
		l.r.Refused.Add(1)
		return Result{Code: 1045, Message: err.Error()}
	}
	l.state = Done
	l.r.Accepted.Add(1)
	return Result{Accepted: true, Account: acct.Name, User: acct.User, Host: acct.Host, RequireSSL: acct.RequireSSL}
}

// Abort closes the Source connection. Safe to call in any state.
func (l *Login) Abort() {
	if l.conn != nil {
		if l.state == Done {
			l.conn.Quit()
		} else {
			l.conn.Close()
		}
		l.conn = nil
	}
	if l.state != Done {
		l.state = Closed
	}
}

// State returns the login's state.
func (l *Login) State() State { return l.state }

// Method returns the method the plug-in speaks.
func (l *Login) Method() string { return l.method }
