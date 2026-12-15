package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/s4chdev/voxen/internal/identity"
	"github.com/s4chdev/voxen/internal/invite"
	"github.com/s4chdev/voxen/internal/ipc"
	"github.com/s4chdev/voxen/internal/room"
	"github.com/s4chdev/voxen/internal/signaling/protocol"
)

// fakeTrust is an in-memory PeerResolver for membership tests.
type fakeTrust struct {
	keys  map[string]ed25519.PublicKey
	bound int
}

func newFakeTrust() *fakeTrust { return &fakeTrust{keys: make(map[string]ed25519.PublicKey)} }

func (f *fakeTrust) VerifiedKey(fp identity.Fingerprint) (ed25519.PublicKey, bool) {
	pub, ok := f.keys[fp.String()]
	return pub, ok
}

func (f *fakeTrust) IsPinned(identity.Fingerprint) bool { return false }

func (f *fakeTrust) BindKey(pub ed25519.PublicKey) error {
	f.keys[identity.FingerprintFromPublic(pub).String()] = pub
	return nil
}

func (f *fakeTrust) InviteBound(pub ed25519.PublicKey) error {
	f.bound++
	f.keys[identity.FingerprintFromPublic(pub).String()] = pub
	return nil
}

type nopLogger struct{}

func (nopLogger) Info(string, ...any)  {}
func (nopLogger) Warn(string, ...any)  {}
func (nopLogger) Debug(string, ...any) {}
func (nopLogger) Error(string, ...any) {}

func newTestController(t *testing.T) (*Controller, *identity.Identity, *fakeTrust) {
	t.Helper()
	id, err := identity.New("host")
	if err != nil {
		t.Fatal(err)
	}
	trust := newFakeTrust()
	c := NewController(nil, trust, id, nopLogger{}, ControllerConfig{})
	c.roomID = "room-1"
	c.creatorKey = append(ed25519.PublicKey(nil), id.PublicKey...)
	c.isCreator = true
	return c, id, trust
}

func signedDecision(t *testing.T, id *identity.Identity, roomID, action string, pub ed25519.PublicKey, seq uint64) protocol.MembershipDecision {
	t.Helper()
	d := protocol.MembershipDecision{
		RoomID:    roomID,
		Action:    action,
		PublicKey: hex.EncodeToString(pub),
		Sequence:  seq,
	}
	signMembershipDecision(id, &d)
	return d
}

func TestMembershipDecisionRoundTrip(t *testing.T) {
	creator, err := identity.New("creator")
	if err != nil {
		t.Fatal(err)
	}
	target, err := identity.New("target")
	if err != nil {
		t.Fatal(err)
	}
	d := signedDecision(t, creator, "room-1", protocol.ActionRemove, target.PublicKey, 1)

	if err := verifyMembershipDecision(creator.PublicKey, d); err != nil {
		t.Fatalf("valid decision rejected: %v", err)
	}

	tampered := []struct {
		name string
		edit func(*protocol.MembershipDecision)
	}{
		{"action", func(d *protocol.MembershipDecision) { d.Action = protocol.ActionAdmit }},
		{"target", func(d *protocol.MembershipDecision) { d.PublicKey = hex.EncodeToString(creator.PublicKey) }},
		{"sequence", func(d *protocol.MembershipDecision) { d.Sequence++ }},
		{"room", func(d *protocol.MembershipDecision) { d.RoomID = "room-2" }},
		{"signature", func(d *protocol.MembershipDecision) { d.Signature = "" }},
	}
	for _, tc := range tampered {
		bad := d
		tc.edit(&bad)
		if err := verifyMembershipDecision(creator.PublicKey, bad); err == nil {
			t.Fatalf("tampered decision (%s) was accepted", tc.name)
		}
	}

	other, err := identity.New("someone-else")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMembershipDecision(other.PublicKey, d); err == nil {
		t.Fatal("decision verified against the wrong creator key")
	}
}

func TestMembershipDecisionRejectsWrongRoomAndReplay(t *testing.T) {
	c, creator, trust := newTestController(t)
	target, err := identity.New("target")
	if err != nil {
		t.Fatal(err)
	}

	wrongRoom := signedDecision(t, creator, "other-room", protocol.ActionAdmit, target.PublicKey, 1)
	c.onMembershipDecision(context.Background(), envelope(t, protocol.TypeAdmit, wrongRoom))
	if trust.bound != 0 {
		t.Fatal("a decision for another room was applied")
	}

	first := signedDecision(t, creator, "room-1", protocol.ActionAdmit, target.PublicKey, 1)
	c.onMembershipDecision(context.Background(), envelope(t, protocol.TypeAdmit, first))
	if trust.bound != 1 {
		t.Fatalf("valid admit was not applied (bound=%d)", trust.bound)
	}

	// The same sequence again is a replay and must be ignored.
	c.onMembershipDecision(context.Background(), envelope(t, protocol.TypeAdmit, first))
	if trust.bound != 1 {
		t.Fatalf("replayed decision was applied (bound=%d)", trust.bound)
	}

	// A stale remove with a lower sequence must not override the admit.
	stale := signedDecision(t, creator, "room-1", protocol.ActionRemove, target.PublicKey, 0)
	if err := verifyMembershipDecision(creator.PublicKey, stale); err == nil {
		t.Fatal("a decision with sequence 0 should not verify")
	}
}

func TestMembershipDecisionIgnoresForgedSender(t *testing.T) {
	c, _, _ := newTestController(t)
	attacker, err := identity.New("attacker")
	if err != nil {
		t.Fatal(err)
	}
	victim, err := identity.New("victim")
	if err != nil {
		t.Fatal(err)
	}
	// The attacker signs a removal naming the victim; the creator key is different.
	forged := signedDecision(t, attacker, "room-1", protocol.ActionRemove, victim.PublicKey, 1)
	c.onMembershipDecision(context.Background(), envelope(t, protocol.TypeRemove, forged))
	if _, denied := c.denied[identity.FingerprintFromPublic(victim.PublicKey).String()]; denied {
		t.Fatal("a decision signed by a non-creator was applied")
	}
}

func TestRemovePeerRequiresCreator(t *testing.T) {
	c, _, _ := newTestController(t)
	c.isCreator = false
	if _, err := c.RemovePeer(context.Background(), "anyone", ""); err == nil {
		t.Fatal("a non-creator removed a participant")
	}
}

func TestResolvePeerByNameFingerprintAndPrefix(t *testing.T) {
	c, _, _ := newTestController(t)
	bob, err := identity.New("bob")
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.FingerprintFromPublic(bob.PublicKey)
	c.sessions["peer-b"] = &peerSession{
		peerID: "peer-b", fingerprint: fp.String(), displayName: "bob",
		pub: bob.PublicKey, state: room.ConnConnected,
	}

	for _, ref := range []string{"bob", "BOB", fp.String(), strings.ToLower(strings.ReplaceAll(fp.String(), " ", "")), fp.String()[:9]} {
		got, err := c.resolvePeer(ref)
		if err != nil {
			t.Fatalf("resolve %q: %v", ref, err)
		}
		if got.fingerprint != fp.String() || got.peerID != "peer-b" {
			t.Fatalf("resolve %q returned %+v", ref, got)
		}
	}

	carol, err := identity.New("carol")
	if err != nil {
		t.Fatal(err)
	}
	c.sessions["peer-c"] = &peerSession{
		peerID: "peer-c", fingerprint: identity.FingerprintFromPublic(carol.PublicKey).String(),
		displayName: "carol", pub: carol.PublicKey, state: room.ConnConnected,
	}
	if _, err := c.resolvePeer("nobody"); err == nil {
		t.Fatal("resolved a name that is not in the call")
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	got := normalizeFingerprint("C697 1df6-abdd:7317")
	if got != "c6971df6abdd7317" {
		t.Fatalf("normalizeFingerprint = %q", got)
	}
}

func TestRemovalLeavesAnExplanation(t *testing.T) {
	c, creator, _ := newTestController(t)
	d := signedDecision(t, creator, "room-1", protocol.ActionRemove, creator.PublicKey, 1)
	c.applyDecision(d)
	if c.Note() != "removed by the host" {
		t.Fatalf("note = %q, want the removal reason", c.Note())
	}
}

func TestMalformedCodeIsABadRequest(t *testing.T) {
	err := roomError(fmt.Errorf("%w: expected 12 characters", invite.ErrMalformed))
	var ipcErr *ipc.Error
	if !errors.As(err, &ipcErr) || ipcErr.Code != ipc.CodeBadRequest {
		t.Fatalf("malformed code mapped to %v, want bad_request", err)
	}
}

func envelope(t *testing.T, typ string, d protocol.MembershipDecision) protocol.Envelope {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Envelope{Version: protocol.ProtocolVersion, Type: typ, From: "peer-a", Payload: raw}
}
