package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s4chdev/voxen/internal/identity"
	"github.com/s4chdev/voxen/internal/invite"
	"github.com/s4chdev/voxen/internal/ipc"
	"github.com/s4chdev/voxen/internal/media"
	"github.com/s4chdev/voxen/internal/room"
	"github.com/s4chdev/voxen/internal/security"
	"github.com/s4chdev/voxen/internal/signaling"
	"github.com/s4chdev/voxen/internal/signaling/protocol"
)

// Controller errors surfaced to the CLI.
var (
	ErrNoRoom        = errors.New("controller: not in a room")
	ErrRoomBusy      = errors.New("controller: already in a room")
	ErrSignalingDown = errors.New("controller: signaling server is unreachable")
	ErrPeerUnknown   = errors.New("controller: no such participant")
	ErrPeerRemoved   = errors.New("controller: participant was removed by the host")
	// ErrNotCreator is returned when a participant other than the call creator
	// tries to admit or remove someone.
	ErrNotCreator = room.ErrNotCreator
)

// Controller joins the control plane (signaling + room state) to the media plane
// (authenticated peer sessions).
//
// The mesh rule: for every remote peer this process maintains one independently
// authenticated session. The peer with the lexicographically smaller public key
// sends the offer, which makes offer direction deterministic so two peers cannot
// both offer at once.
type Controller struct {
	media media.Manager
	trust PeerResolver
	log   Logger
	// onPeerGone is called when a participant leaves, so per-peer state held
	// outside the controller (the audio bridge's speaking and mute maps) does not
	// outlive the session and leak into a later rejoin.
	onPeerGone func(peerID string)

	mu     sync.Mutex
	client *signaling.Client
	room   *room.Room
	roomID string
	// codeCheck is the check portion of the code this call issued, empty when this
	// participant joined rather than created. Only the creator validates acceptances.
	codeCheck string
	sessions  map[string]*peerSession // keyed by signaling peer ID
	// roomMembers holds names learned out of band from invite acceptances, keyed by
	// fingerprint. The signaling roster carries a display name too, but it is
	// server-supplied; this is the one the peer proved it owns.
	roomMembers map[string]memberInfo
	// pendingPeers holds participants that joined but have not yet proved the invite
	// code. Their session starts when the proof arrives.
	pendingPeers map[string]protocol.PeerInfo
	// creatorKey is the room creator's identity. The creator knows it as its own
	// key; a joiner learns it from the room state and verifies it against the code.
	// Membership decisions are only accepted when signed by this key.
	creatorKey ed25519.PublicKey
	// isCreator reports whether this daemon created the room, and may therefore
	// admit or remove participants.
	isCreator bool
	// decisionSeq is the sequence used for outgoing decisions, per target
	// fingerprint. lastDecision is the highest accepted incoming sequence.
	decisionSeq  map[string]uint64
	lastDecision map[string]uint64
	// admitted records the decisions this creator has issued, so a participant who
	// joins later can be told who else the creator admitted.
	admitted map[string]admittedPeer
	// denied holds identities this participant was told to remove, with the reason.
	// A denied identity gets no media until the creator admits it again.
	denied map[string]string
	// deferredOffers holds offers from peers that are not yet admitted, keyed by
	// fingerprint. An admission decision replays them, which closes the race between
	// "the newcomer is admitted" and "an offer from the newcomer arrives".
	deferredOffers map[string]protocol.Envelope
	identity       *identity.Identity
	cfg            ControllerConfig

	// events is a bounded ring of recent lifecycle events for "voxen status".
	events []ipc.RoomEvent
	// note explains why the last call ended when that is not obvious, such as a
	// removal by the host. It survives LeaveRoom so "voxen status" can say it.
	note   string
	closed bool
	wg     sync.WaitGroup
}

// PeerResolver is the identity-plane lookup the controller uses. It is injected
// so the controller cannot read key files directly.
type PeerResolver interface {
	// VerifiedKey returns the stored key for a verified fingerprint, if one is
	// bound.
	VerifiedKey(fingerprint identity.Fingerprint) (ed25519.PublicKey, bool)
	// IsPinned reports a verified fingerprint with no key bound yet.
	IsPinned(fingerprint identity.Fingerprint) bool
	// BindKey completes a pin with the key that was just observed. It fails if
	// the key does not hash to the pinned fingerprint, so a mismatched key can
	// never silently take over a pin.
	BindKey(pub ed25519.PublicKey) error
	// InviteBound records a key that was authenticated by a verified invite code.
	//
	// The distinction matters: this is trust-on-first-use, established because the
	// user possessed the code, not because they compared a fingerprint. Recording
	// it as verified keeps the mesh usable; the note on the entry says how it was
	// established so an audit can tell the two apart.
	InviteBound(pub ed25519.PublicKey) error
}

// Logger is the small logging surface the controller needs.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Debug(msg string, args ...any)
	Error(msg string, args ...any)
}

// ControllerConfig is the runtime configuration for a room join.
type ControllerConfig struct {
	SignalingURL string
	DisplayName  string
	MaxMembers   int
	// JoinTimeout bounds the room handshake.
	JoinTimeout time.Duration
}

// peerSession is the local state for one remote participant.
type peerSession struct {
	peerID      string
	fingerprint string
	displayName string
	session     media.Session
	state       room.ConnectionState
	lastError   string
	// speaking is set by the audio bridge when this peer's audio is above the
	// speech threshold. It is local observation, not a claim from the peer.
	speaking bool
	// muted suppresses this peer's audio locally. It is a local playback control:
	// the peer keeps sending, and voxen simply does not play it.
	muted bool
	// pub is the peer's verified public key, kept so a membership decision can
	// name it without another trust-store lookup.
	pub ed25519.PublicKey
	// offerer records whether this side initiated negotiation, for diagnostics.
	offerer bool
}

// NewController builds a controller bound to a media manager and trust lookup.
func NewController(mediaMgr media.Manager, trust PeerResolver, id *identity.Identity, log Logger, cfg ControllerConfig) *Controller {
	if cfg.JoinTimeout <= 0 {
		cfg.JoinTimeout = 20 * time.Second
	}
	if cfg.MaxMembers <= 0 {
		cfg.MaxMembers = 5
	}
	return &Controller{
		media:          mediaMgr,
		trust:          trust,
		identity:       id,
		log:            log,
		cfg:            cfg,
		sessions:       make(map[string]*peerSession),
		roomMembers:    make(map[string]memberInfo),
		pendingPeers:   make(map[string]protocol.PeerInfo),
		decisionSeq:    make(map[string]uint64),
		lastDecision:   make(map[string]uint64),
		admitted:       make(map[string]admittedPeer),
		denied:         make(map[string]string),
		deferredOffers: make(map[string]protocol.Envelope),
	}
}

// CreateRoom connects to signaling, creates a room and starts serving the mesh.
func (c *Controller) CreateRoom(ctx context.Context) (ipc.RoomResult, error) {
	c.mu.Lock()
	if c.roomID != "" {
		c.mu.Unlock()
		return ipc.RoomResult{}, ErrRoomBusy
	}
	c.mu.Unlock()

	client, err := c.connect(ctx)
	if err != nil {
		return ipc.RoomResult{}, err
	}

	joinCtx, cancel := context.WithTimeout(ctx, c.cfg.JoinTimeout)
	defer cancel()
	info, err := client.CreateRoom(joinCtx)
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("controller: create room: %w", err)
	}

	// Complete the shared code with a check derived from our own key. The joiner
	// recomputes it from the key it is handed, so a substituted key fails.
	code, err := invite.Parse(info.Code + "0000")
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("controller: server issued an invalid room code: %w", err)
	}
	full, err := code.WithCheck(c.identity.PublicKey)
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}

	c.mu.Lock()
	c.codeCheck = full.Check
	c.isCreator = true
	c.creatorKey = append(ed25519.PublicKey(nil), c.identity.PublicKey...)
	c.note = ""
	c.mu.Unlock()

	if err := c.activate(ctx, client, info.RoomID, info.Members); err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}
	c.log.Info("room created", "room", info.RoomID, "code", full.String(), "members", len(info.Members))
	return ipc.RoomResult{
		Room: c.roomState(),
		// ShareCode is the one thing the caller needs to tell other people.
		ShareCode: full.String(),
	}, nil
}

// JoinRoom joins an existing room and starts serving the mesh.
func (c *Controller) JoinRoom(ctx context.Context, roomID string) (ipc.RoomResult, error) {
	if roomID == "" {
		return ipc.RoomResult{}, errors.New("controller: room id is required")
	}
	c.mu.Lock()
	if c.roomID != "" {
		c.mu.Unlock()
		return ipc.RoomResult{}, ErrRoomBusy
	}
	c.mu.Unlock()

	client, err := c.connect(ctx)
	if err != nil {
		return ipc.RoomResult{}, err
	}

	joinCtx, cancel := context.WithTimeout(ctx, c.cfg.JoinTimeout)
	defer cancel()
	info, err := client.JoinRoom(joinCtx, roomID)
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("controller: join room: %w", err)
	}

	// Joining by room ID proves nothing about who created the room, so this
	// participant has no verified creator key and ignores membership decisions.
	// The CLI's supported path is joining by code.
	c.mu.Lock()
	c.isCreator = false
	c.creatorKey = nil
	c.note = ""
	c.mu.Unlock()

	if err := c.activate(ctx, client, info.RoomID, info.Members); err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}
	c.log.Info("joined room", "room", info.RoomID, "members", len(info.Members))
	return ipc.RoomResult{Room: c.roomState()}, nil
}

// JoinRoomByCode joins using the short code a person shares.
//
// The code carries a check derived from the inviter's key, and the server supplies
// that key with the roster. Recomputing the check is what stops a compromised server
// from substituting its own identity: a swapped key produces a different check, and
// the join is refused before any media is negotiated.
func (c *Controller) JoinRoomByCode(ctx context.Context, codeText string) (ipc.RoomResult, error) {
	code, err := invite.Parse(codeText)
	if err != nil {
		return ipc.RoomResult{}, err
	}
	if code.Check == "" {
		return ipc.RoomResult{}, fmt.Errorf("%w: the code is missing its check", invite.ErrMalformed)
	}

	c.mu.Lock()
	if c.roomID != "" {
		c.mu.Unlock()
		return ipc.RoomResult{}, ErrRoomBusy
	}
	c.mu.Unlock()

	client, err := c.connect(ctx)
	if err != nil {
		return ipc.RoomResult{}, err
	}

	joinCtx, cancel := context.WithTimeout(ctx, c.cfg.JoinTimeout)
	defer cancel()

	// The code's room portion identifies the room; the server resolves it.
	info, err := client.JoinRoomByCode(joinCtx, code.Room)
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("controller: join room: %w", err)
	}

	// Verify before anything else. This is the step that makes the code a trust
	// anchor rather than a hint.
	// The signaling protocol advertises public keys as lowercase hex, not base64.
	// Decoding with the wrong codec produced "invalid inviter key" for a perfectly
	// good key, which is exactly the kind of mismatch that only shows up when the
	// two halves are finally run against each other.
	creatorKey, err := hex.DecodeString(info.CreatorKey)
	if err != nil || len(creatorKey) != ed25519.PublicKeySize {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("controller: server supplied an invalid inviter key")
	}
	if err := code.Verify(ed25519.PublicKey(creatorKey)); err != nil {
		client.Close()
		return ipc.RoomResult{}, fmt.Errorf("%w: refusing to join a call whose identity does not match the code", err)
	}
	c.log.Info("invite code verified against the inviter's key",
		"room", info.RoomID, "check", code.Check)

	// Remember the creator's verified identity: membership decisions are only
	// accepted when signed by it.
	c.mu.Lock()
	c.creatorKey = pubFrom(creatorKey)
	c.isCreator = false
	c.note = ""
	c.mu.Unlock()

	// Record the verified inviter in the trust store so the mesh can authenticate
	// them without the user doing anything further.
	if err := c.trust.InviteBound(pubFrom(creatorKey)); err != nil {
		c.log.Debug("could not record the inviter's key", "error", err)
	}

	// Tell the room we accepted this code, and prove it. The creator uses this to
	// trust us in return: without it only the joiner would trust anyone, and the
	// mesh would never form, because both sides must be authenticated.
	acceptance := acceptancePayload{
		CodeCheck:    code.Check,
		PublicKey:    hex.EncodeToString(c.identity.PublicKey),
		DisplayName:  c.identity.DisplayName,
		SignedAtUnix: time.Now().Unix(),
	}
	sig := c.identity.Sign(acceptanceSigningBytes(code.Check, c.identity.PublicKey))
	payload, err := json.Marshal(acceptance)
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}
	wrapperBytes, err := json.Marshal(acceptanceEnvelope{
		Acceptance: payload,
		Signature:  base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}
	_ = client.Send(ctx, protocol.Envelope{
		Version: protocol.ProtocolVersion,
		Type:    protocol.TypeInviteAccept,
		Payload: wrapperBytes,
	})

	if err := c.activate(ctx, client, info.RoomID, info.Members); err != nil {
		client.Close()
		return ipc.RoomResult{}, err
	}
	c.log.Info("joined room by code", "room", info.RoomID, "members", len(info.Members))
	return ipc.RoomResult{Room: c.roomState()}, nil
}

// acceptancePayload is what a joiner announces after verifying a code.
type acceptancePayload struct {
	// CodeCheck is the check portion of the code the joiner accepted. Echoing it
	// proves the joiner saw the same code the creator issued.
	CodeCheck    string `json:"code_check"`
	PublicKey    string `json:"public_key"`
	DisplayName  string `json:"display_name"`
	SignedAtUnix int64  `json:"signed_at"`
}

// acceptanceEnvelope wraps the payload with its signature.
type acceptanceEnvelope struct {
	Acceptance json.RawMessage `json:"acceptance"`
	Signature  string          `json:"signature"`
}

// acceptanceSigningBytes is the domain-separated transcript a joiner signs.
func acceptanceSigningBytes(codeCheck string, pub ed25519.PublicKey) []byte {
	buf := make([]byte, 0, 64+len(codeCheck)+len(pub))
	buf = append(buf, []byte("voxen/v1/invite-acceptance|")...)
	buf = append(buf, []byte(codeCheck)...)
	buf = append(buf, '|')
	buf = append(buf, pub...)
	return buf
}

// pubFrom converts raw bytes to a public key.
func pubFrom(b []byte) ed25519.PublicKey { return ed25519.PublicKey(b) }

func (c *Controller) connect(ctx context.Context) (*signaling.Client, error) {
	if c.cfg.SignalingURL == "" {
		return nil, errors.New("controller: no signaling URL configured")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := signaling.Connect(dialCtx, signaling.ClientConfig{
		URL:         c.cfg.SignalingURL,
		DisplayName: c.cfg.DisplayName,
		PublicKey:   hex.EncodeToString(c.identity.PublicKey),
		Timeout:     10 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignalingDown, err)
	}
	return client, nil
}

// activate builds the room state machine and starts the relay loop.
//
// initialMembers is the roster returned by the join/create handshake. Those
// messages were consumed before the relay loop started, so existing members must
// be dialled explicitly here; otherwise a peer joining a room that already has
// participants would wait forever for a peer.join event that already happened.
func (c *Controller) activate(ctx context.Context, client *signaling.Client, roomID string, initialMembers []protocol.PeerInfo) error {
	trustAdapter := &trustChecker{resolver: c.trust}
	rm, err := room.New(room.Options{
		RoomID:          roomID,
		MaxParticipants: c.cfg.MaxMembers,
		Self:            c.identity,
		Trust:           trustAdapter,
		RosterPolicy: security.MembershipPolicy{
			ExpectedRoom: roomID,
			MaxClockSkew: time.Minute,
		},
	})
	if err != nil {
		return err
	}
	// A peer-created room has no separate administrator in this build: the local
	// identity acts as the roster authority, which is what a private room means.
	c.mu.Lock()
	isCreator := c.isCreator
	c.mu.Unlock()
	role := room.RoleMember
	if isCreator {
		role = room.RoleCreator
	}
	if err := rm.BeginJoin(role); err != nil {
		return err
	}

	roster := security.NewRoomMembership(roomID, 1, c.identity.PublicKey, []security.Member{
		{PublicKey: c.identity.PublicKey, DisplayName: c.identity.DisplayName},
	}, 24*time.Hour)
	if err := rm.Activate(roster, 1); err != nil {
		return err
	}

	c.mu.Lock()
	c.client = client
	c.room = rm
	c.roomID = roomID
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.relayLoop(ctx, client)
	}()

	// Dial peers that were already in the room when we joined.
	for _, m := range initialMembers {
		if m.PeerID == client.PeerID() {
			continue
		}
		c.onPeerJoined(ctx, client, m)
	}
	return nil
}

// relayLoop is the single reader for the signaling connection. It must never
// block: authentication and other long operations run in their own goroutines so
// ICE candidates keep flowing.
func (c *Controller) relayLoop(ctx context.Context, client *signaling.Client) {
	for {
		env, err := client.Recv(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				c.recordEvent(ipc.RoomEvent{Kind: "signaling_closed", Message: err.Error()})
				c.log.Warn("signaling connection ended", "error", err)
			}
			return
		}
		c.handleEnvelope(ctx, client, env)
	}
}

func (c *Controller) handleEnvelope(ctx context.Context, client *signaling.Client, env protocol.Envelope) {
	switch env.Type {
	case protocol.TypeRoomState:
		var payload protocol.RoomStatePayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return
		}
		for _, m := range payload.Members {
			if m.PeerID == client.PeerID() {
				continue
			}
			c.onPeerJoined(ctx, client, m)
		}
	case protocol.TypePeerJoin:
		var m protocol.PeerInfo
		if err := json.Unmarshal(env.Payload, &m); err != nil {
			return
		}
		if m.PeerID == client.PeerID() {
			return
		}
		c.onPeerJoined(ctx, client, m)
	case protocol.TypeInviteAccept:
		c.onInviteAcceptance(ctx, env)
	case protocol.TypeAdmit, protocol.TypeRemove:
		c.onMembershipDecision(ctx, env)
	case protocol.TypePeerLeave:
		c.onPeerLeft(ctx, env.From)
	case protocol.TypeOffer:
		c.onOffer(ctx, client, env)
	case protocol.TypeAnswer:
		c.onAnswer(ctx, client, env)
	case protocol.TypeICECandidate:
		c.onCandidate(ctx, env)
	case protocol.TypeError:
		var payload protocol.ErrorPayload
		_ = json.Unmarshal(env.Payload, &payload)
		c.recordEvent(ipc.RoomEvent{Kind: "signaling_error", Message: payload.Code + ": " + payload.Message})
		c.log.Warn("signaling error", "code", payload.Code, "message", payload.Message)
	}
}

// ensureSession returns the session for a peer, creating it if necessary.
//
// Both the offerer and the answerer call this. The answerer must be able to build
// a session on demand when an offer arrives: a peer may offer before this side has
// processed the corresponding peer.join, and dropping that offer would leave both
// sides waiting forever. Returns nil if a session already existed.
func (c *Controller) ensureSession(ctx context.Context, peerID string, pub ed25519.PublicKey, fingerprint, displayName string, weOffer bool) (*peerSession, error) {
	c.mu.Lock()
	if reason, denied := c.denied[fingerprint]; denied {
		c.mu.Unlock()
		return nil, fmt.Errorf("%w (%s)", ErrPeerRemoved, reason)
	}
	if _, exists := c.sessions[peerID]; exists {
		c.mu.Unlock()
		return nil, nil
	}
	if len(c.sessions)+1 > c.cfg.MaxMembers {
		c.mu.Unlock()
		return nil, errors.New("room is full")
	}
	roomID := c.roomID
	c.mu.Unlock()

	// Only the offerer chooses the session ID. The answerer starts with a
	// placeholder and adopts the initiator's ID from the offer, because in WebRTC
	// the offer defines the negotiation.
	sessionID := "await-offer"
	if weOffer {
		generated, err := media.NewSessionID()
		if err != nil {
			return nil, err
		}
		sessionID = generated
	}

	sess, err := c.media.NewSession(ctx, media.SessionSpec{
		RoomID:        roomID,
		SessionID:     sessionID,
		PeerPublicKey: pub,
	})
	if err != nil {
		return nil, err
	}

	ps := &peerSession{
		peerID:      peerID,
		fingerprint: fingerprint,
		displayName: displayName,
		session:     sess,
		state:       room.ConnConnecting,
		offerer:     weOffer,
		pub:         append(ed25519.PublicKey(nil), pub...),
	}

	c.mu.Lock()
	if _, exists := c.sessions[peerID]; exists {
		// Lost a race with a concurrent caller; discard ours.
		c.mu.Unlock()
		_ = sess.Close()
		return nil, nil
	}
	c.sessions[peerID] = ps
	c.mu.Unlock()

	sess.SetCandidateHandler(func(cand media.ICECandidatePayload) {
		raw, err := json.Marshal(cand)
		if err != nil {
			return
		}
		c.sendToPeer(ctx, peerID, protocol.TypeICECandidate, raw)
	})
	return ps, nil
}

// peerKeyFromStatement derives a peer's key from its signed statement and
// authorises it against the trust store.
//
// The statement is attacker-supplied, so its key is used only as a candidate: it
// must hash to a fingerprint the local user verified. That is the same rule
// applied to keys advertised over signaling, just reached through a different
// message, so a peer cannot bypass verification by offering first.
func (c *Controller) peerKeyFromStatement(stmt *security.SessionStatement, peerID string) (ed25519.PublicKey, string, string, error) {
	if stmt == nil || len(stmt.IssuerPublicKey) != ed25519.PublicKeySize {
		return nil, "", "", errors.New("offer has no usable identity statement")
	}
	candidate := ed25519.PublicKey(stmt.IssuerPublicKey)
	fp := identity.FingerprintFromPublic(candidate)

	if verified, ok := c.trust.VerifiedKey(fp); ok {
		return verified, fp.String(), "", nil
	}
	if c.trust.IsPinned(fp) {
		if err := c.trust.BindKey(candidate); err != nil {
			return nil, "", "", fmt.Errorf("pinned identity could not be bound: %w", err)
		}
		c.log.Info("completed a fingerprint pin from an offer", "fingerprint", fp.String(), "peer", peerID)
		return candidate, fp.String(), "", nil
	}
	return nil, "", "", fmt.Errorf("identity %s is not verified; run 'voxen verify %s' first", fp.Short(), fp)
}

// currentClient returns the live signaling client, or nil.
func (c *Controller) currentClient() *signaling.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client
}

// sendToPeer relays one envelope to a peer over the current signaling client.
func (c *Controller) sendToPeer(ctx context.Context, peerID, typ string, payload json.RawMessage) {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil {
		return
	}
	_ = client.Send(ctx, protocol.Envelope{
		Version: protocol.ProtocolVersion, Type: typ, To: peerID, Payload: payload,
	})
}

// onPeerJoined decides whether to serve or initiate a session with a new peer.
func (c *Controller) onPeerJoined(ctx context.Context, client *signaling.Client, peer protocol.PeerInfo) {
	pub, fingerprint, err := c.peerKey(peer)
	if err != nil {
		// The peer may be in the middle of proving the invite code. The joiner sends
		// its acceptance immediately after joining, but the server delivers peer.join
		// first, so refusing here would reject every joiner before their proof
		// arrives. Hold the peer instead and start the session when the acceptance
		// lands.
		c.mu.Lock()
		if c.pendingPeers == nil {
			c.pendingPeers = make(map[string]protocol.PeerInfo)
		}
		c.pendingPeers[peer.PeerID] = peer
		c.mu.Unlock()

		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_pending", PeerID: peer.PeerID, DisplayName: peer.DisplayName,
			Message: "waiting for the participant to prove the invite code",
		})
		c.log.Debug("peer joined but is not yet authenticated; waiting for its invite proof",
			"peer", peer.PeerID, "display_name", peer.DisplayName, "reason", err.Error())
		return
	}

	weOffer := compareKeys(c.identity.PublicKey, pub) < 0
	ps, err := c.ensureSession(ctx, peer.PeerID, pub, fingerprint, peer.DisplayName, weOffer)
	if err != nil {
		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_failed", PeerID: peer.PeerID, Message: err.Error(),
		})
		c.log.Error("cannot create media session", "peer", peer.PeerID, "error", err)
		return
	}
	if ps == nil {
		// Already had a session; nothing more to do.
		return
	}
	sess := ps.session

	if weOffer {
		// Offer from a goroutine: CreateOffer is quick, but authentication must
		// never run on the relay reader.
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.startOffer(ctx, client, peer.PeerID, sess)
		}()
	}
	c.recordEvent(ipc.RoomEvent{
		Kind: "peer_connected", PeerID: peer.PeerID, DisplayName: peer.DisplayName,
		Fingerprint: fingerprint,
	})
}

// startOffer negotiates as the initiating side and waits for authentication.
func (c *Controller) startOffer(ctx context.Context, client *signaling.Client, peerID string, sess media.Session) {
	offer, err := sess.CreateOffer(ctx)
	if err != nil {
		c.failSession(peerID, fmt.Errorf("create offer: %w", err))
		return
	}
	raw, err := json.Marshal(offer)
	if err != nil {
		c.failSession(peerID, err)
		return
	}
	if err := client.Send(ctx, protocol.Envelope{
		Version: protocol.ProtocolVersion, Type: protocol.TypeOffer,
		To: peerID, Payload: raw,
	}); err != nil {
		c.failSession(peerID, fmt.Errorf("send offer: %w", err))
	}
}

// onOffer answers an incoming offer.
func (c *Controller) onOffer(ctx context.Context, client *signaling.Client, env protocol.Envelope) {
	var offer media.Negotiation
	if err := json.Unmarshal(env.Payload, &offer); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "protocol_error", Message: "malformed offer"})
		return
	}

	c.mu.Lock()
	ps, ok := c.sessions[env.From]
	sess := media.Session(nil)
	if ok {
		sess = ps.session
	}
	c.mu.Unlock()

	if !ok {
		// The offer may arrive before this side processed the peer.join for the
		// sender. Build the session now instead of dropping the offer: dropping it
		// leaves both peers waiting until the negotiation times out.
		pub, fingerprint, displayName, err := c.peerKeyFromStatement(offer.Statement, env.From)
		if err != nil {
			// A participant may offer before the creator's admission decision reaches
			// this side. Hold the offer and replay it when the decision lands instead
			// of rejecting a peer that is about to be admitted.
			if fp := statementFingerprint(offer.Statement); fp != "" {
				c.mu.Lock()
				if len(c.deferredOffers) < 32 {
					c.deferredOffers[fp] = env
					c.mu.Unlock()
					c.recordEvent(ipc.RoomEvent{
						Kind: "peer_pending", PeerID: env.From,
						Message: "offer held until the host admits this identity",
					})
					return
				}
				c.mu.Unlock()
			}
			c.recordEvent(ipc.RoomEvent{
				Kind: "peer_rejected", PeerID: env.From,
				Message: "offer from a peer that cannot be authenticated: " + err.Error(),
			})
			return
		}
		created, err := c.ensureSession(ctx, env.From, pub, fingerprint, displayName, false)
		if err != nil {
			c.recordEvent(ipc.RoomEvent{
				Kind: "peer_failed", PeerID: env.From, Message: "cannot answer offer: " + err.Error(),
			})
			return
		}
		if created == nil {
			// A concurrent path created it; retry the lookup.
			c.mu.Lock()
			ps, ok = c.sessions[env.From]
			if ok {
				sess = ps.session
			}
			c.mu.Unlock()
			if !ok {
				return
			}
		} else {
			sess = created.session
		}
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		answer, _, err := sess.AcceptOffer(ctx, &offer)
		if err != nil {
			c.failSession(env.From, err)
			return
		}
		raw, err := json.Marshal(answer)
		if err != nil {
			c.failSession(env.From, err)
			return
		}
		if err := client.Send(ctx, protocol.Envelope{
			Version: protocol.ProtocolVersion, Type: protocol.TypeAnswer,
			To: env.From, Payload: raw,
		}); err != nil {
			c.failSession(env.From, fmt.Errorf("send answer: %w", err))
			return
		}
		c.awaitAuth(ctx, env.From, sess)
	}()
}

// onAnswer completes negotiation on the initiating side.
func (c *Controller) onAnswer(ctx context.Context, client *signaling.Client, env protocol.Envelope) {
	var answer media.Negotiation
	if err := json.Unmarshal(env.Payload, &answer); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "protocol_error", Message: "malformed answer"})
		return
	}

	c.mu.Lock()
	ps, ok := c.sessions[env.From]
	sess := media.Session(nil)
	if ok {
		sess = ps.session
	}
	c.mu.Unlock()
	if !ok {
		return
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if _, err := sess.AcceptAnswer(ctx, &answer); err != nil {
			c.failSession(env.From, err)
			return
		}
		c.awaitAuth(ctx, env.From, sess)
	}()
}

// awaitAuth blocks until the identity binding completes, then marks the peer
// connected. Only after this may audio flow.
func (c *Controller) awaitAuth(ctx context.Context, peerID string, sess media.Session) {
	authCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := sess.Authenticate(authCtx)
	if err != nil {
		c.failSession(peerID, err)
		return
	}
	if !info.RemoteCertVerified {
		c.failSession(peerID, errors.New("peer certificate was not verified"))
		return
	}

	c.mu.Lock()
	if ps, ok := c.sessions[peerID]; ok {
		ps.state = room.ConnConnected
		ps.lastError = ""
	}
	c.mu.Unlock()

	c.log.Info("peer session authenticated",
		"peer", peerID, "dtls_fingerprint", security.FingerprintHex(info.DTLSFingerprint))
	c.recordEvent(ipc.RoomEvent{
		Kind: "peer_authenticated", PeerID: peerID,
		Message: "direct encrypted path established",
	})
}

// onCandidate applies a trickled candidate.
func (c *Controller) onCandidate(ctx context.Context, env protocol.Envelope) {
	var cand media.ICECandidatePayload
	if err := json.Unmarshal(env.Payload, &cand); err != nil {
		return
	}
	c.mu.Lock()
	ps, ok := c.sessions[env.From]
	var sess media.Session
	if ok {
		sess = ps.session
	}
	c.mu.Unlock()
	if !ok {
		return
	}
	if err := sess.AddICECandidate(ctx, cand); err != nil {
		c.log.Debug("candidate rejected", "peer", env.From, "error", err)
	}
}

func (c *Controller) failSession(peerID string, err error) {
	// Give the user the actual reason. "no direct path" and "authentication
	// failed" call for completely different responses, and a generic message
	// would hide which one happened.
	reason := err.Error()
	if errors.Is(err, media.ErrNoDirectRoute) {
		reason = "no direct path to peer. voxen does not relay media, so this call " +
			"cannot connect; both sides need a network that allows direct UDP or a STUN server that does"
	}
	c.mu.Lock()
	if ps, ok := c.sessions[peerID]; ok {
		ps.state = room.ConnFailed
		ps.lastError = reason
		if ps.session != nil {
			_ = ps.session.Close()
		}
		delete(c.sessions, peerID)
	}
	c.mu.Unlock()
	if c.onPeerGone != nil {
		c.onPeerGone(peerID)
	}
	c.log.Warn("peer session failed", "peer", peerID, "error", err)
	c.recordEvent(ipc.RoomEvent{Kind: "peer_failed", PeerID: peerID, Message: reason})
}

// LeaveRoom tears down every session and disconnects from signaling.
func (c *Controller) LeaveRoom(reason string) error {
	c.mu.Lock()
	client := c.client
	rm := c.room
	hadRoom := c.roomID != ""
	roomID := c.roomID
	sessions := make([]*peerSession, 0, len(c.sessions))
	for _, ps := range c.sessions {
		sessions = append(sessions, ps)
	}
	c.sessions = make(map[string]*peerSession)
	c.pendingPeers = make(map[string]protocol.PeerInfo)
	c.roomMembers = make(map[string]memberInfo)
	c.denied = make(map[string]string)
	c.deferredOffers = make(map[string]protocol.Envelope)
	c.admitted = make(map[string]admittedPeer)
	c.decisionSeq = make(map[string]uint64)
	c.lastDecision = make(map[string]uint64)
	c.creatorKey = nil
	c.isCreator = false
	c.codeCheck = ""
	c.client = nil
	c.room = nil
	c.roomID = ""
	c.mu.Unlock()

	if !hadRoom {
		return ErrNoRoom
	}
	if rm != nil {
		rm.Leave()
	}
	for _, ps := range sessions {
		if ps.session != nil {
			_ = ps.session.Close()
		}
	}
	if client != nil {
		_ = client.Send(context.Background(), protocol.Envelope{
			Version: protocol.ProtocolVersion, Type: protocol.TypeRoomLeave,
		})
		_ = client.Close()
	}
	c.log.Info("left room", "room", roomID, "reason", reason)
	c.recordEvent(ipc.RoomEvent{Kind: "left", Message: reason})
	return nil
}

func (c *Controller) onPeerLeft(_ context.Context, peerID string) {
	c.mu.Lock()
	ps, ok := c.sessions[peerID]
	delete(c.sessions, peerID)
	c.mu.Unlock()
	if !ok {
		return
	}
	if ps.session != nil {
		_ = ps.session.Close()
	}
	if c.onPeerGone != nil {
		c.onPeerGone(peerID)
	}
	c.log.Info("peer left", "peer", peerID)
	c.recordEvent(ipc.RoomEvent{Kind: "peer_left", PeerID: peerID})
}

// peerKey validates that a peer's advertised key is one the local user verified.
func (c *Controller) peerKey(peer protocol.PeerInfo) (ed25519.PublicKey, string, error) {
	raw, err := hex.DecodeString(peer.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, "", errors.New("peer advertised an invalid public key")
	}
	pub := ed25519.PublicKey(raw)
	fp := identity.FingerprintFromPublic(pub)

	// Case 1: the key is stored and verified.
	if verified, ok := c.trust.VerifiedKey(fp); ok {
		return verified, fp.String(), nil
	}

	// Case 2: the user pinned this fingerprint before meeting the peer. The
	// advertised key hashes to the pin by construction (fp is its hash), so
	// accepting it is exactly what the pin authorised. Bind it so the store
	// records which key satisfied the pin.
	if c.trust.IsPinned(fp) {
		if err := c.trust.BindKey(pub); err != nil {
			return nil, "", fmt.Errorf("identity %s is pinned but could not be bound: %w", fp.Short(), err)
		}
		c.log.Info("completed a fingerprint pin", "fingerprint", fp.String(), "display_name", peer.DisplayName)
		return pub, fp.String(), nil
	}

	return nil, "", fmt.Errorf(
		"identity %s is not verified; run 'voxen verify %s' first", fp.Short(), fp)
}

// RoomState reports the local view for IPC.
func (c *Controller) roomState() ipc.RoomState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.roomID == "" {
		// Keep the note: after a removal the call is gone, and that is exactly when
		// the explanation matters.
		return ipc.RoomState{Note: c.note}
	}
	state := "active"
	if c.room == nil {
		state = "inactive"
	}
	role := room.RoleMember
	if c.isCreator {
		role = room.RoleCreator
	}
	return ipc.RoomState{
		InRoom:    true,
		RoomID:    c.roomID,
		Role:      string(role),
		JoinState: state,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Note:      c.note,
	}
}

// Sessions returns the live media sessions, for the audio bridge to fan out to.
//
// Only authenticated sessions are returned: sending to a session before the
// identity binding completes is refused by the session itself, but excluding it
// here avoids pointless work and keeps the capture loop cheap.
func (c *Controller) Sessions() []media.Session {
	peers := c.ActivePeers()
	out := make([]media.Session, 0, len(peers))
	for _, p := range peers {
		out = append(out, p.Session)
	}
	return out
}

// ActivePeers returns the connected sessions with the identity they belong to.
//
// The audio bridge needs the identity to attribute received audio, which is what
// makes a speaking indicator possible at all.
func (c *Controller) ActivePeers() []media.ActivePeer {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]media.ActivePeer, 0, len(c.sessions))
	for _, ps := range c.sessions {
		if ps.session != nil && ps.state == room.ConnConnected {
			out = append(out, media.ActivePeer{
				PeerID:      ps.peerID,
				Fingerprint: ps.fingerprint,
				DisplayName: ps.displayName,
				Session:     ps.session,
			})
		}
	}
	return out
}

// SetPeerGoneHook installs a callback invoked when a participant leaves.
func (c *Controller) SetPeerGoneHook(fn func(peerID string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onPeerGone = fn
}

// setSpeaking records a peer's local speech state. Called by the audio bridge on
// transitions only.
func (c *Controller) setSpeaking(peerID string, speaking bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ps, ok := c.sessions[peerID]; ok {
		ps.speaking = speaking
	}
}

// SetPeerMuted records the local mute state for a participant.
func (c *Controller) SetPeerMuted(peerID string, muted bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ps, ok := c.sessions[peerID]
	if !ok {
		return ErrPeerUnknown
	}
	ps.muted = muted
	return nil
}

// Peers reports per-peer state for IPC.
func (c *Controller) Peers() []ipc.PeerState {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ipc.PeerState, 0, len(c.sessions))
	for _, ps := range c.sessions {
		stats := media.SessionStats{}
		if ps.session != nil {
			stats = ps.session.Stats()
		}
		out = append(out, ipc.PeerState{
			ID:          ps.peerID,
			DisplayName: c.nameLocked(ps),
			Fingerprint: ps.fingerprint,
			Verified:    true,
			Connection:  string(ps.state),
			RTTMillis:   int(stats.RTT / time.Millisecond),
			PacketLoss:  stats.PacketLoss,
			LastError:   ps.lastError,
			Direct:      !stats.Relayed && stats.LocalCandidate != "",
			Speaking:    ps.speaking,
			Muted:       ps.muted,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SignalingState reports the connection state for "voxen status".
func (c *Controller) SignalingState() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		return string(signaling.StateDisconnected)
	}
	return string(c.client.State())
}

// Note explains why the last call ended, when that is not obvious.
func (c *Controller) Note() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.note
}

// Events returns recent lifecycle events, oldest first.
func (c *Controller) Events() []ipc.RoomEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ipc.RoomEvent, len(c.events))
	copy(out, c.events)
	return out
}

// maxEvents bounds the event ring.
const maxEvents = 64

// nameLocked resolves a peer's display name. The caller must hold c.mu.
func (c *Controller) nameLocked(ps *peerSession) string {
	if ps.displayName != "" {
		return ps.displayName
	}
	if m, ok := c.roomMembers[ps.fingerprint]; ok {
		return m.DisplayName
	}
	return ""
}

func (c *Controller) recordEvent(e ipc.RoomEvent) {
	if e.At == "" {
		e.At = time.Now().UTC().Format(time.RFC3339)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) >= maxEvents {
		copy(c.events, c.events[1:])
		c.events[maxEvents-1] = e
		return
	}
	c.events = append(c.events, e)
}

// Close stops the controller and every session. Safe to call more than once.
func (c *Controller) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	client := c.client
	c.mu.Unlock()

	_ = c.LeaveRoom("shutdown")
	if client != nil {
		_ = client.Close()
	}
	c.wg.Wait()
}

// trustChecker adapts the injected resolver to the room's TrustChecker interface.
type trustChecker struct {
	resolver PeerResolver
}

func (t *trustChecker) IsVerified(fp identity.Fingerprint) bool {
	if _, ok := t.resolver.VerifiedKey(fp); ok {
		return true
	}
	// A pin is a verified trust decision even before its key is bound: the user
	// compared the fingerprint. The key check happens at session setup.
	return t.resolver.IsPinned(fp)
}

func (t *trustChecker) Level(fp identity.Fingerprint) string {
	if t.IsVerified(fp) {
		return string(identity.TrustVerified)
	}
	return string(identity.TrustUnverified)
}

// compareKeys orders public keys lexicographically to pick the offerer.
func compareKeys(a, b ed25519.PublicKey) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// onInviteAcceptance records a joiner that proved it accepted our code.
//
// This is what makes the one-code flow symmetric. The joiner verified the creator's
// key against the code, and the creator now trusts the joiner because the joiner
// demonstrated it holds the same code: it echoed the check and signed the
// transcript. A participant who guessed a room name but never saw the code cannot
// produce this signature.
func (c *Controller) onInviteAcceptance(_ context.Context, env protocol.Envelope) {
	var wrapper acceptanceEnvelope
	if err := json.Unmarshal(env.Payload, &wrapper); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "protocol_error", PeerID: env.From, Message: "malformed acceptance"})
		return
	}
	var payload acceptancePayload
	if err := json.Unmarshal(wrapper.Acceptance, &payload); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "protocol_error", PeerID: env.From, Message: "malformed acceptance payload"})
		return
	}

	// Only the creator is the authority on its own code.
	c.mu.Lock()
	ourCheck := c.codeCheck
	c.mu.Unlock()
	if ourCheck == "" {
		return
	}
	if !strings.EqualFold(payload.CodeCheck, ourCheck) {
		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_rejected", PeerID: env.From,
			Message: "a participant presented a code check that does not match this call",
		})
		return
	}

	pub, err := hex.DecodeString(payload.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		c.recordEvent(ipc.RoomEvent{Kind: "peer_rejected", PeerID: env.From, Message: "invalid key in acceptance"})
		return
	}
	sig, err := base64.StdEncoding.DecodeString(wrapper.Signature)
	if err != nil {
		return
	}
	if !identity.Verify(ed25519.PublicKey(pub), acceptanceSigningBytes(payload.CodeCheck, pub), sig) {
		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_rejected", PeerID: env.From,
			Message: "acceptance signature is invalid",
		})
		return
	}

	if err := c.trust.InviteBound(ed25519.PublicKey(pub)); err != nil {
		c.log.Debug("could not record the joiner's key", "error", err)
	}

	// Keep the name the joiner announced so the roster is readable. Without this the
	// creator's peer list shows a fingerprint and no name, which is correct but
	// unhelpful.
	fp := identity.FingerprintFromPublic(ed25519.PublicKey(pub))
	c.mu.Lock()
	for _, ps := range c.sessions {
		if ps.fingerprint == fp.String() && ps.displayName == "" {
			ps.displayName = payload.DisplayName
		}
	}
	if payload.DisplayName != "" {
		if m, ok := c.roomMembers[fp.String()]; ok {
			m.DisplayName = payload.DisplayName
			c.roomMembers[fp.String()] = m
		} else {
			c.roomMembers[fp.String()] = memberInfo{DisplayName: payload.DisplayName}
		}
	}
	c.mu.Unlock()

	// Tell the room this identity is admitted. The signed decision is what lets the
	// other participants trust the newcomer without a separate fingerprint
	// comparison, and what makes a removal stick everywhere.
	c.admitProvenPeer(context.Background(), env.From, ed25519.PublicKey(pub), payload.DisplayName)

	// If this peer was held back while unauthenticated, start its session now. This
	// is the other half of the ordering fix in onPeerJoined.
	c.mu.Lock()
	held, wasHeld := c.pendingPeers[env.From]
	delete(c.pendingPeers, env.From)
	c.mu.Unlock()
	if wasHeld {
		c.log.Info("invite proof received; starting the session that was waiting",
			"peer", env.From, "display_name", held.DisplayName)
		// Run off the reader goroutine: starting a session negotiates.
		client := c.currentClient()
		if client != nil {
			go c.onPeerJoined(context.Background(), client, held)
		}
	}

	c.log.Info("participant proved the invite code; trusting it for this call",
		"peer", env.From, "display_name", payload.DisplayName)
}

// memberInfo is what the controller learns about a participant beyond its key.
type memberInfo struct {
	DisplayName string
}
