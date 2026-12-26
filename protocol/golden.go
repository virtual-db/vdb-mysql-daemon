// Package protocol — golden.go
//
// Golden examples: one encoded example of every message, written to
// testdata/ by `go test ./protocol/tests -update`, read back by the codec
// tests and by the PROTO suite's stubcore, which compares every frame vdb.so
// sends with them (doc 07 §6).
package protocol

import "google.golang.org/protobuf/proto"

// Golden is one named example frame.
type Golden struct {
	Name string
	Op   Op
	Msg  proto.Message
}

// Goldens returns the examples, requests then replies.
func Goldens() []Golden {
	return []Golden{
		{"Hello", OpHello, &Hello{Version: Version, Kind: ConnKind_CONN_DATA, Build: "8.4.11/vdb.so 0.1.0", ConnId: 7}},
		{"AuthBegin", OpAuthBegin, &AuthBegin{User: "alice", Host: "10.0.0.5", Method: "caching_sha2_password", Secure: true, Tls: true}},
		{"AuthAnswer", OpAuthAnswer, &AuthAnswer{Answer: make([]byte, 32)}},
		{"AuthPass", OpAuthPass, &AuthPass{Password: []byte("secret")}},
		{"AuthAbort", OpAuthAbort, &Empty{}},
		{"Rewrite", OpRewrite, &Rewrite{ConnId: 7, Statement: "CREATE TABLE t (a int) ENGINE=InnoDB"}},
		{"Ping", OpPing, &Empty{}},
		{"DdlCaptured", OpDdlCaptured, &DdlCaptured{ConnId: 7, Statement: "CREATE VIEW v AS SELECT 1", Database: "shop", SqlMode: "ONLY_FULL_GROUP_BY", Definer: "app@%", Kind: 1, ObjectName: "v"}},
		{"Event", OpEvent, &Event{Kind: EventKind_EVENT_STATEMENT, ConnId: 7, Account: "app@%", Host: "10.0.0.5", Digest: "abc", DurationUs: 120, Rows: 1}},
		{"QueryReceived", OpQueryReceived, &QueryReceived{ConnId: 7, Statement: "SELECT 1", Database: "shop"}},
		{"Connect", OpConnect, &Event{Kind: EventKind_EVENT_CONNECT, ConnId: 7, Account: "app", Host: "10.0.0.5"}},
		{"Error", OpError, &Error{Code: 1, Index: 0, Message: "Duplicate entry for key 'PRIMARY'"}},
		// Replies.
		{"HelloReply", OpHello.Reply(), &HelloReply{Version: Version, Build: "vdb-mysql 0.1.0"}},
		{"EmptyReply", OpPing.Reply(), &Empty{}},
		{"AuthBeginReply", OpAuthBegin.Reply(), &AuthBeginReply{Scramble: make([]byte, 20), Method: "caching_sha2_password"}},
		{"AuthReply", OpAuthAnswer.Reply(), &AuthReply{Result: AuthResult_AUTH_ACCEPTED, Account: "'alice'@'10.%'", User: "alice", Host: "10.%"}},
		{"RewriteReply", OpRewrite.Reply(), &RewriteReply{Remove: []*ByteRange{{Start: 22, End: 36}}}},
		{"QueryReceivedReply", OpQueryReceived.Reply(), &QueryReceivedReply{Statement: "SELECT 1"}},
	}
}
