// Package events is the event channel: Rewrite, Ping, DdlCaptured, Event,
// QueryReceived and Connect from the statements plug-in (implementation plan
// doc 09 §5). It passes on connection and statement events and runs the query
// hook; what a statement means to a server is the product's to say.
package events

import (
	"sync"
	"time"

	"github.com/virtual-db/vdb-mysql-daemon/protocol"
)

// Range is a part of a statement to remove, in bytes.
type Range struct{ Start, End int }

// Query is one completed statement.
type Query struct {
	Query, Digest, Database, Account string
	Duration                         time.Duration
	RowsAffected, RowsSent           int64
	ErrorCode                        uint16
}

// Core is what events are passed to.
type Core interface {
	ConnectionOpened(connID uint64, account, addr string) error
	ConnectionClosed(connID uint64, account, addr string)
	QueryReceived(connID uint64, query, database string) (string, error)
	QueryCompleted(connID uint64, q Query)
}

// Product is what the product answers.
type Product struct {
	Core Core
	// Intercept reports whether every statement is to be sent as QueryReceived.
	Intercept func() bool
	// Rewrite returns the parts of a statement the server must not see.
	Rewrite func(statement string) []Range
	// DDL is told each DDL statement the server ran.
	DDL func(m *protocol.DdlCaptured) error
}

// Counts are per-connection statement counters for vdb.sessions.
type Counts struct {
	Statements int64
	Rows       int64
}

// Handler implements protocol.EventHandler.
type Handler struct {
	p Product

	mu     sync.Mutex
	counts map[uint64]*Counts
	conns  map[uint64][2]string // account, host
}

// New returns a Handler.
func New(p Product) *Handler {
	return &Handler{p: p, counts: map[uint64]*Counts{}, conns: map[uint64][2]string{}}
}

// Hello tells the plug-in whether to send every statement as QueryReceived.
func (h *Handler) Hello(*protocol.Hello) (*protocol.HelloReply, error) {
	return &protocol.HelloReply{QueryIntercept: h.p.Intercept != nil && h.p.Intercept()}, nil
}

// Counts returns a connection's counters.
func (h *Handler) Counts(conn uint64) Counts {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.counts[conn]; c != nil {
		return *c
	}
	return Counts{}
}

// Serve serves one event connection.
func (h *Handler) Serve(c *protocol.Conn, _ *protocol.Hello) {
	for {
		op, body, err := c.ReadRequest()
		if err != nil {
			return
		}
		switch op {
		case protocol.OpRewrite:
			var m protocol.Rewrite
			if err := protocol.Decode(body, &m); err != nil {
				return
			}
			rs := h.p.Rewrite(m.Statement)
			rep := &protocol.RewriteReply{Unchanged: len(rs) == 0}
			for _, r := range rs {
				rep.Remove = append(rep.Remove, &protocol.ByteRange{Start: uint32(r.Start), End: uint32(r.End)})
			}
			_ = c.Reply(op, rep)
		case protocol.OpPing:
			_ = c.Reply(op, &protocol.Empty{})
		case protocol.OpDdlCaptured:
			var m protocol.DdlCaptured
			if err := protocol.Decode(body, &m); err != nil {
				return
			}
			if err := h.p.DDL(&m); err != nil {
				_ = c.Fail(&protocol.Error{Code: protocol.CodeInternal, Message: err.Error()})
				continue
			}
			_ = c.Reply(op, &protocol.Empty{})
		case protocol.OpEvent:
			var m protocol.Event
			if err := protocol.Decode(body, &m); err != nil {
				return
			}
			h.event(&m)
		case protocol.OpQueryReceived:
			var m protocol.QueryReceived
			if err := protocol.Decode(body, &m); err != nil {
				return
			}
			q, err := h.p.Core.QueryReceived(m.ConnId, m.Statement, m.Database)
			if err != nil {
				_ = c.Fail(&protocol.Error{Code: protocol.CodeRefused, Message: err.Error()})
				continue
			}
			_ = c.Reply(op, &protocol.QueryReceivedReply{Statement: q})
		case protocol.OpConnect:
			var m protocol.Event
			if err := protocol.Decode(body, &m); err != nil {
				return
			}
			if err := h.connect(&m); err != nil {
				_ = c.Fail(&protocol.Error{Code: protocol.CodeRefused, Message: err.Error()})
				continue
			}
			_ = c.Reply(op, &protocol.Empty{})
		default:
			_ = c.Fail(&protocol.Error{Code: protocol.CodeProtocol, Message: "unexpected op on an event connection"})
			return
		}
	}
}

// connect runs vdb.connection.opened for a client that mysqld has let in; an
// error refuses it. mysqld also reports the logins it refused itself, with
// their error code: those opened no connection, and mysqld reports no
// disconnect for them.
func (h *Handler) connect(m *protocol.Event) error {
	if m.ErrorCode != 0 {
		return nil
	}
	h.mu.Lock()
	h.conns[m.ConnId] = [2]string{m.Account, m.Host}
	h.mu.Unlock()
	err := h.p.Core.ConnectionOpened(m.ConnId, m.Account, m.Host)
	if err != nil {
		h.mu.Lock()
		delete(h.conns, m.ConnId)
		h.mu.Unlock()
	}
	return err
}

func (h *Handler) event(m *protocol.Event) {
	switch m.Kind {
	case protocol.EventKind_EVENT_CONNECT: // a version 2 vdb.so
		_ = h.connect(m)
	case protocol.EventKind_EVENT_DISCONNECT:
		h.mu.Lock()
		delete(h.conns, m.ConnId)
		delete(h.counts, m.ConnId)
		h.mu.Unlock()
		h.p.Core.ConnectionClosed(m.ConnId, m.Account, m.Host)
	case protocol.EventKind_EVENT_STATEMENT:
		h.mu.Lock()
		c := h.counts[m.ConnId]
		if c == nil {
			c = &Counts{}
			h.counts[m.ConnId] = c
		}
		c.Statements++
		c.Rows += int64(m.Rows)
		h.mu.Unlock()
		h.p.Core.QueryCompleted(m.ConnId, Query{Query: m.Query, Digest: m.Digest, Database: m.Database, Account: m.Account,
			Duration: time.Duration(m.DurationUs) * time.Microsecond, RowsAffected: int64(m.Rows), RowsSent: int64(m.RowsSent),
			ErrorCode: uint16(m.ErrorCode)})
	}
}
