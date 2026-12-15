// Package protocol defines the control-plane wire protocol shared by the voxen
// client and the self-hosted signaling server.
//
// The types here are the normative Go representation of docs/protocol.md. Both
// processes import this package, so the wire format cannot drift between them.
// The server relays SDP and ICE verbatim and never sees audio.
package protocol

import (
	"encoding/json"
	"time"
)

// ProtocolVersion is the signaling wire version.
const ProtocolVersion = 1

// Message types exchanged over the WebSocket.
const (
	TypeHello        = "hello"
	TypeWelcome      = "welcome"
	TypeRoomCreate   = "room.create"
	TypeRoomJoin     = "room.join"
	TypeRoomLeave    = "room.leave"
	TypeRoomState    = "room.state"
	TypePeerJoin     = "peer.join"
	TypePeerLeave    = "peer.leave"
	TypeOffer        = "sdp.offer"
	TypeAnswer       = "sdp.answer"
	TypeICECandidate = "ice.candidate"
	TypeICEEnd       = "ice.end"
	TypeRoster       = "roster"
	// TypeInviteAccept is a joiner proving it holds the shared code. It is sent to
	// the creator, which is the only participant that can check it.
	TypeInviteAccept = "invite.accept"
	// TypeAdmit and TypeRemove carry a creator-signed membership decision. They are
	// relayed to every participant, which verifies the signature before acting:
	// the signaling server is not trusted to make membership decisions.
	TypeAdmit  = "admit"
	TypeRemove = "remove"
	TypeError  = "error"
	TypePing   = "ping"
	TypePong   = "pong"
)

// Membership actions carried in a MembershipDecision.
const (
	ActionAdmit  = "admit"
	ActionRemove = "remove"
)

// Error codes returned in an error envelope.
const (
	CodeBadRequest      = "bad_request"
	CodeUnauthorized    = "unauthorized"
	CodeRoomNotFound    = "room_not_found"
	CodeRoomFull        = "room_full"
	CodeNotMember       = "not_member"
	CodeProtocol        = "protocol_violation"
	CodeVersionMismatch = "version_mismatch"
	CodeInternal        = "internal"
)

// Envelope is the single frame type.
type Envelope struct {
	Version int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Room    string          `json:"room,omitempty"`
	From    string          `json:"from,omitempty"`
	To      string          `json:"to,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	SentAt  time.Time       `json:"sent_at,omitempty"`
}

// Hello is the first client message.
//
// Proof is a signature over the domain-separated handshake transcript. It proves
// key possession to the server but grants no trust to peers: peer trust comes
// only from the signed session statements exchanged later.
type Hello struct {
	ProtocolVersion int    `json:"protocol_version"`
	DisplayName     string `json:"display_name"`
	PublicKey       string `json:"public_key"`
	Proof           string `json:"proof,omitempty"`
	RoomID          string `json:"room_id,omitempty"`
}

// Welcome is the server's hello response.
type Welcome struct {
	ProtocolVersion int    `json:"protocol_version"`
	PeerID          string `json:"peer_id"`
	ServerName      string `json:"server_name"`
	Challenge       string `json:"challenge,omitempty"`
}

// RoomStatePayload is the roster as known by the server.
type RoomStatePayload struct {
	RoomID    string     `json:"room_id"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
	Members   []PeerInfo `json:"members"`
	// Code is the short, human-readable room code. It is derived from the room ID,
	// so it is stable across reconnects, and it is what a user shares.
	Code string `json:"code,omitempty"`
	// CreatorKey is the room creator's Ed25519 public key, base64. A joiner
	// recomputes the code's key check against it; a substituted key fails.
	CreatorKey string `json:"creator_key,omitempty"`
}

// PeerInfo is one participant as advertised by the server.
type PeerInfo struct {
	PeerID      string    `json:"peer_id"`
	DisplayName string    `json:"display_name"`
	PublicKey   string    `json:"public_key"`
	JoinedAt    time.Time `json:"joined_at"`
}

// MembershipDecision is the room creator's signed admission or removal of one
// identity.
//
// It is the authority for mesh membership. Every participant verifies the
// signature against the creator key it obtained from the shared code, so a peer
// (or the signaling server) cannot admit itself or remove someone else. Sequence
// increases per target identity, which makes an old admit or remove a no-op.
type MembershipDecision struct {
	RoomID    string `json:"room_id"`
	Action    string `json:"action"`
	PublicKey string `json:"public_key"` // hex-encoded Ed25519 key of the target
	// DisplayName and Reason are advisory context, not part of the signature.
	DisplayName  string `json:"display_name,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Sequence     uint64 `json:"sequence"`
	IssuedAtUnix int64  `json:"issued_at"`
	Signature    string `json:"signature"` // base64 over SignedBytes
}

// ErrorPayload is a server-side error response.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
