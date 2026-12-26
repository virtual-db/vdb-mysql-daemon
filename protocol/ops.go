// Package protocol is the Hello, login and event part of the plug-in protocol
// between vdb.so and VDB (implementation plan doc 07). Row and kill messages
// are in vdb-mysql-storage's protocol package.
//
// Transport: one Unix stream socket (mode 0600). Every frame is 1 byte op,
// 4 bytes little-endian body length, then the body. A reply uses its
// request's op with the high bit set; an error reply is op 0xFF. The first
// message of every connection is Hello, naming its kind.
package protocol

// Op is a frame's operation code.
type Op uint8

// All connections.
const (
	OpHello Op = 0x01
)

// Login channel.
const (
	OpAuthBegin  Op = 0x60
	OpAuthAnswer Op = 0x61
	OpAuthPass   Op = 0x62
	OpAuthAbort  Op = 0x63
)

// Event channel.
const (
	OpRewrite       Op = 0x70
	OpPing          Op = 0x71
	OpDdlCaptured   Op = 0x72
	OpEvent         Op = 0x73
	OpQueryReceived Op = 0x74
	OpConnect       Op = 0x75 // an Event of kind CONNECT that waits for the answer
)

// OpError is an error reply.
const OpError Op = 0xFF

// ReplyBit marks a reply.
const ReplyBit Op = 0x80

// Reply returns the reply op of a request op.
func (o Op) Reply() Op { return o | ReplyBit }

var opNames = map[Op]string{
	OpHello: "Hello", OpAuthBegin: "AuthBegin", OpAuthAnswer: "AuthAnswer", OpAuthPass: "AuthPass",
	OpAuthAbort: "AuthAbort", OpRewrite: "Rewrite", OpPing: "Ping", OpDdlCaptured: "DdlCaptured",
	OpEvent: "Event", OpQueryReceived: "QueryReceived", OpConnect: "Connect", OpError: "Error",
}

// String names the op.
func (o Op) String() string {
	if n, ok := opNames[o]; ok {
		return n
	}
	if n, ok := opNames[o&^ReplyBit]; ok && o&ReplyBit != 0 {
		return n + "Reply"
	}
	const d = "0123456789abcdef"
	return "Op(0x" + string([]byte{d[o>>4], d[o&15]}) + ")"
}
