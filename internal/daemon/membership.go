package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/s4chdev/voxen/internal/identity"
	"github.com/s4chdev/voxen/internal/ipc"
	"github.com/s4chdev/voxen/internal/room"
	"github.com/s4chdev/voxen/internal/security"
	"github.com/s4chdev/voxen/internal/signaling/protocol"
)

// Membership decisions are how a call is moderated.
//
// The person who started the call is the only one who can admit or remove a
// participant. Each decision is signed with that person's Ed25519 key and relayed
// to every participant, which verifies the signature against the creator key it
// obtained from the shared code. The signaling server only relays the bytes: it
// cannot admit a peer or remove one, because it cannot produce the signature.
//
// Admission is also what makes a three-person call work from a single code.
// Without it each participant would have to compare fingerprints with every other
// participant before audio flowed. The creator's signed admission is the transitive
// trust statement: "I checked this person's code proof, so you may talk to them".

// admittedPeer is one identity the creator has admitted, kept so participants who
// join later can be told who else is already trusted.
type admittedPeer struct {
	PublicKey   ed25519.PublicKey
	DisplayName string
	Decision    protocol.MembershipDecision
}

// peerRef is a resolved participant reference, from the local view.
type peerRef struct {
	pub         ed25519.PublicKey
	fingerprint string
	peerID      string
	displayName string
}

// membershipSigningBytes is the canonical transcript a decision signs.
//
// Only the security-relevant fields are covered. Display name and reason are
// advisory text shown to people; they cannot change who is admitted.
func membershipSigningBytes(d protocol.MembershipDecision) []byte {
	buf := make([]byte, 0, 96+len(d.RoomID)+len(d.PublicKey))
	buf = append(buf, []byte("voxen/v1/membership-decision|")...)
	buf = append(buf, []byte(d.RoomID)...)
	buf = append(buf, '|')
	buf = append(buf, []byte(d.Action)...)
	buf = append(buf, '|')
	buf = append(buf, []byte(strings.ToLower(d.PublicKey))...)
	buf = append(buf, '|')
	buf = strconv.AppendUint(buf, d.Sequence, 10)
	buf = append(buf, '|')
	buf = strconv.AppendInt(buf, d.IssuedAtUnix, 10)
	return buf
}

// signMembershipDecision fills in the signature field.
func signMembershipDecision(id *identity.Identity, d *protocol.MembershipDecision) {
	d.PublicKey = strings.ToLower(d.PublicKey)
	d.Signature = base64.StdEncoding.EncodeToString(id.Sign(membershipSigningBytes(*d)))
}

// verifyMembershipDecision checks a decision against the room creator's key.
func verifyMembershipDecision(creator ed25519.PublicKey, d protocol.MembershipDecision) error {
	if len(creator) != ed25519.PublicKeySize {
		return errors.New("no creator key for this call")
	}
	if d.RoomID == "" {
		return errors.New("decision is missing a room id")
	}
	if d.Action != protocol.ActionAdmit && d.Action != protocol.ActionRemove {
		return fmt.Errorf("unknown membership action %q", d.Action)
	}
	raw, err := hex.DecodeString(d.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return errors.New("decision names an invalid public key")
	}
	if d.Sequence == 0 {
		return errors.New("decision has no sequence")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil {
		return errors.New("decision signature is not valid base64")
	}
	if !identity.Verify(creator, membershipSigningBytes(d), sig) {
		return errors.New("decision signature does not verify against the call creator")
	}
	return nil
}

// AdmitPeer reverses a removal, or records that an identity may participate.
// Only the creator may call it.
func (c *Controller) AdmitPeer(ctx context.Context, peer, reason string) (ipc.RoomResult, error) {
	return c.decide(ctx, protocol.ActionAdmit, peer, reason)
}

// RemovePeer removes a participant from the call. Only the creator may call it.
//
// The decision is signed and relayed to every participant, so the removed person
// loses their media sessions everywhere, not just on the creator's machine. It also
// leaves the signaling room. Rejoining requires the creator to admit them again.
func (c *Controller) RemovePeer(ctx context.Context, peer, reason string) (ipc.RoomResult, error) {
	return c.decide(ctx, protocol.ActionRemove, peer, reason)
}

func (c *Controller) decide(ctx context.Context, action, peer, reason string) (ipc.RoomResult, error) {
	c.mu.Lock()
	roomID := c.roomID
	isCreator := c.isCreator
	c.mu.Unlock()
	if roomID == "" {
		return ipc.RoomResult{}, ErrNoRoom
	}
	if !isCreator {
		return ipc.RoomResult{}, ErrNotCreator
	}
	if reason == "" {
		if action == protocol.ActionRemove {
			reason = "removed by the host"
		} else {
			reason = "admitted by the host"
		}
	}

	target, err := c.resolvePeer(peer)
	if err != nil {
		return ipc.RoomResult{}, err
	}

	c.mu.Lock()
	c.decisionSeq[target.fingerprint]++
	seq := c.decisionSeq[target.fingerprint]
	c.mu.Unlock()

	d := protocol.MembershipDecision{
		RoomID:       roomID,
		Action:       action,
		PublicKey:    hex.EncodeToString(target.pub),
		DisplayName:  target.displayName,
		Reason:       reason,
		Sequence:     seq,
		IssuedAtUnix: time.Now().Unix(),
	}
	signMembershipDecision(c.identity, &d)

	c.mu.Lock()
	if action == protocol.ActionAdmit {
		c.admitted[target.fingerprint] = admittedPeer{
			PublicKey:   append(ed25519.PublicKey(nil), target.pub...),
			DisplayName: target.displayName,
			Decision:    d,
		}
	} else {
		delete(c.admitted, target.fingerprint)
	}
	c.mu.Unlock()

	c.broadcastDecision(ctx, d, "")
	c.applyDecision(d)
	c.log.Info("membership decision issued",
		"action", action, "peer", target.displayName, "fingerprint", target.fingerprint,
		"peer_id", target.peerID, "sequence", d.Sequence, "reason", reason)
	return ipc.RoomResult{Room: c.roomState()}, nil
}

// admitProvenPeer runs on the creator when a participant proves it holds the code.
//
// The new participant is sent the decisions for everyone already admitted *before*
// the creator tells those participants about the newcomer. That ordering means each
// side knows the other is admitted by the time a media offer can arrive; without it
// the first offer can be rejected as unverified and never retried.
func (c *Controller) admitProvenPeer(ctx context.Context, peerID string, pub ed25519.PublicKey, displayName string) {
	fp := identity.FingerprintFromPublic(pub)

	c.mu.Lock()
	roomID := c.roomID
	if roomID == "" {
		c.mu.Unlock()
		return
	}
	// A repeated acceptance (a retransmit, or a rejoin after an explicit admit)
	// must not broadcast another decision. The newcomer still needs the list of
	// identities already admitted, so send that either way.
	if _, ok := c.admitted[fp.String()]; ok {
		if _, denied := c.denied[fp.String()]; !denied {
			prior := make([]protocol.MembershipDecision, 0, len(c.admitted))
			for _, a := range c.admitted {
				prior = append(prior, a.Decision)
			}
			c.mu.Unlock()
			if peerID != "" {
				c.sendDecisionsTo(ctx, peerID, prior)
			}
			return
		}
	}
	c.decisionSeq[fp.String()]++
	seq := c.decisionSeq[fp.String()]
	c.mu.Unlock()

	d := protocol.MembershipDecision{
		RoomID:       roomID,
		Action:       protocol.ActionAdmit,
		PublicKey:    hex.EncodeToString(pub),
		DisplayName:  displayName,
		Reason:       "admitted by the host",
		Sequence:     seq,
		IssuedAtUnix: time.Now().Unix(),
	}
	signMembershipDecision(c.identity, &d)

	c.mu.Lock()
	c.admitted[fp.String()] = admittedPeer{
		PublicKey:   append(ed25519.PublicKey(nil), pub...),
		DisplayName: displayName,
		Decision:    d,
	}
	prior := make([]protocol.MembershipDecision, 0, len(c.admitted))
	for _, a := range c.admitted {
		prior = append(prior, a.Decision)
	}
	c.mu.Unlock()

	// First, teach the newcomer who is already trusted.
	if peerID != "" {
		c.sendDecisionsTo(ctx, peerID, prior)
	}
	// Then let the existing participants know the newcomer is trusted.
	c.broadcastDecision(ctx, d, peerID)
	c.applyDecision(d)

	c.log.Info("participant admitted",
		"peer_id", peerID, "fingerprint", fp.String(), "display_name", displayName, "sequence", d.Sequence)
}

// onMembershipDecision verifies and applies a decision relayed from the creator.
func (c *Controller) onMembershipDecision(ctx context.Context, env protocol.Envelope) {
	var d protocol.MembershipDecision
	if err := json.Unmarshal(env.Payload, &d); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "protocol_error", PeerID: env.From, Message: "malformed membership decision"})
		return
	}

	c.mu.Lock()
	creator := append(ed25519.PublicKey(nil), c.creatorKey...)
	roomID := c.roomID
	c.mu.Unlock()
	if roomID == "" || len(creator) == 0 {
		return
	}
	if d.RoomID != roomID {
		c.recordEvent(ipc.RoomEvent{Kind: "peer_rejected", PeerID: env.From, Message: "membership decision is for another call"})
		return
	}
	if (d.Action == protocol.ActionAdmit && env.Type != protocol.TypeAdmit) ||
		(d.Action == protocol.ActionRemove && env.Type != protocol.TypeRemove) {
		c.recordEvent(ipc.RoomEvent{Kind: "peer_rejected", PeerID: env.From, Message: "membership decision type does not match its action"})
		return
	}
	if err := verifyMembershipDecision(creator, d); err != nil {
		c.recordEvent(ipc.RoomEvent{Kind: "peer_rejected", PeerID: env.From, Message: "membership decision rejected: " + err.Error()})
		c.log.Warn("rejected membership decision", "from", env.From, "error", err)
		return
	}

	raw, _ := hex.DecodeString(d.PublicKey)
	fp := identity.FingerprintFromPublic(ed25519.PublicKey(raw)).String()

	c.mu.Lock()
	if d.Sequence <= c.lastDecision[fp] {
		c.mu.Unlock()
		return // replay or stale decision
	}
	c.lastDecision[fp] = d.Sequence
	c.mu.Unlock()

	c.applyDecision(d)
}

// applyDecision updates local state for an admission or removal. It is used for
// decisions received from the creator and for decisions this creator just issued.
func (c *Controller) applyDecision(d protocol.MembershipDecision) {
	raw, err := hex.DecodeString(d.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return
	}
	pub := ed25519.PublicKey(raw)
	fp := identity.FingerprintFromPublic(pub)
	key := fp.String()

	switch d.Action {
	case protocol.ActionAdmit:
		if err := c.trust.InviteBound(pub); err != nil {
			c.log.Debug("could not record admitted identity", "error", err)
		}

		var (
			held    protocol.PeerInfo
			wasHeld bool
			restart *protocol.PeerInfo
		)
		c.mu.Lock()
		delete(c.denied, key)
		for id, p := range c.pendingPeers {
			if peerInfoFingerprint(p) == key {
				held = p
				wasHeld = true
				delete(c.pendingPeers, id)
				break
			}
		}
		for id, ps := range c.sessions {
			if ps.fingerprint != key || ps.state != room.ConnFailed {
				continue
			}
			info := protocol.PeerInfo{PeerID: id, DisplayName: ps.displayName, PublicKey: hex.EncodeToString(ps.pub)}
			restart = &info
			delete(c.sessions, id)
			break
		}
		deferred, hasDeferred := c.deferredOffers[key]
		delete(c.deferredOffers, key)
		c.mu.Unlock()

		if restart != nil {
			c.restartSession(*restart)
		}
		if wasHeld {
			c.restartSession(held)
		}
		if hasDeferred {
			if client := c.currentClient(); client != nil {
				go func() {
					defer func() { _ = recover() }()
					c.onOffer(context.Background(), client, deferred)
				}()
			}
		}
		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_admitted", DisplayName: d.DisplayName,
			Message: "admitted to the call by the host",
		})
		c.log.Info("peer admitted", "fingerprint", key, "display_name", d.DisplayName)

	case protocol.ActionRemove:
		reason := d.Reason
		if reason == "" {
			reason = "removed by the host"
		}

		var gone []*peerSession
		self := bytes.Equal(pub, c.identity.PublicKey)
		c.mu.Lock()
		c.denied[key] = reason
		delete(c.admitted, key)
		delete(c.deferredOffers, key)
		for id, ps := range c.sessions {
			if ps.fingerprint == key {
				gone = append(gone, ps)
				delete(c.sessions, id)
			}
		}
		for id, p := range c.pendingPeers {
			if peerInfoFingerprint(p) == key {
				delete(c.pendingPeers, id)
			}
		}
		c.mu.Unlock()

		for _, ps := range gone {
			if ps.session != nil {
				_ = ps.session.Close()
			}
			if c.onPeerGone != nil {
				c.onPeerGone(ps.peerID)
			}
		}
		c.recordEvent(ipc.RoomEvent{
			Kind: "peer_removed", DisplayName: d.DisplayName,
			Message: reason,
		})
		c.log.Info("peer removed", "fingerprint", key, "display_name", d.DisplayName, "reason", reason)

		if self {
			// The host removed this participant. Leave the call rather than sitting
			// in a room where nobody will send audio. Keep the reason where status
			// and peers can show it: "the call ended" is not an explanation.
			c.mu.Lock()
			c.note = reason
			c.mu.Unlock()
			go func() {
				if err := c.LeaveRoom("removed by the host"); err != nil {
					c.log.Debug("leave after removal", "error", err)
				}
			}()
		}
	}
}

// restartSession re-runs the join path for a peer that was held or failed before
// it was admitted. It never runs on the signaling reader.
func (c *Controller) restartSession(peer protocol.PeerInfo) {
	client := c.currentClient()
	if client == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		c.onPeerJoined(context.Background(), client, peer)
	}()
}

// broadcastDecision relays a decision to every participant except skip.
func (c *Controller) broadcastDecision(ctx context.Context, d protocol.MembershipDecision, skip string) {
	client := c.currentClient()
	if client == nil {
		return
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return
	}
	typ := protocol.TypeAdmit
	if d.Action == protocol.ActionRemove {
		typ = protocol.TypeRemove
	}

	c.mu.Lock()
	targets := make(map[string]struct{}, len(c.sessions)+len(c.pendingPeers))
	for id := range c.sessions {
		targets[id] = struct{}{}
	}
	for id := range c.pendingPeers {
		targets[id] = struct{}{}
	}
	c.mu.Unlock()

	for id := range targets {
		if id == skip {
			continue
		}
		_ = client.Send(ctx, protocol.Envelope{
			Version: protocol.ProtocolVersion, Type: typ, To: id, Payload: raw,
		})
	}
}

// sendDecisionsTo sends a set of decisions to one participant.
func (c *Controller) sendDecisionsTo(ctx context.Context, peerID string, decisions []protocol.MembershipDecision) {
	client := c.currentClient()
	if client == nil {
		return
	}
	for _, d := range decisions {
		raw, err := json.Marshal(d)
		if err != nil {
			continue
		}
		typ := protocol.TypeAdmit
		if d.Action == protocol.ActionRemove {
			typ = protocol.TypeRemove
		}
		_ = client.Send(ctx, protocol.Envelope{
			Version: protocol.ProtocolVersion, Type: typ, To: peerID, Payload: raw,
		})
	}
}

// resolvePeer finds a participant by peer ID, display name, full fingerprint, or
// an unambiguous fingerprint prefix. A full fingerprint that is no longer in the
// room is resolved through the trust store, which is what makes re-admission of
// someone who already left possible.
func (c *Controller) resolvePeer(ref string) (peerRef, error) {
	q := strings.TrimSpace(ref)
	if q == "" {
		return peerRef{}, ErrPeerUnknown
	}
	norm := normalizeFingerprint(q)
	isHex := len(norm) >= 8 && isHexString(norm)

	c.mu.Lock()
	var matches []peerRef
	add := func(r peerRef) {
		for _, m := range matches {
			if m.peerID == r.peerID && m.fingerprint == r.fingerprint {
				return
			}
		}
		matches = append(matches, r)
	}
	for _, ps := range c.sessions {
		r := peerRef{pub: ps.pub, fingerprint: ps.fingerprint, peerID: ps.peerID, displayName: c.nameLocked(ps)}
		if peerMatches(q, norm, isHex, r) {
			add(r)
		}
	}
	for id, p := range c.pendingPeers {
		raw, err := hex.DecodeString(p.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		pub := ed25519.PublicKey(raw)
		r := peerRef{pub: pub, fingerprint: identity.FingerprintFromPublic(pub).String(), peerID: id, displayName: p.DisplayName}
		if peerMatches(q, norm, isHex, r) {
			add(r)
		}
	}
	c.mu.Unlock()

	switch {
	case len(matches) == 1:
		return matches[0], nil
	case len(matches) > 1:
		return peerRef{}, fmt.Errorf("%w: %q matches more than one participant; use a fingerprint", ErrPeerUnknown, ref)
	}

	if len(norm) == 64 {
		fp, err := identity.ParseFingerprint(norm)
		if err != nil {
			return peerRef{}, ErrPeerUnknown
		}
		if pub, ok := c.trust.VerifiedKey(fp); ok {
			return peerRef{pub: pub, fingerprint: fp.String()}, nil
		}
		if c.trust.IsPinned(fp) {
			return peerRef{}, fmt.Errorf("%w: %s is pinned but no key has been seen yet", ErrPeerUnknown, fp.Short())
		}
	}
	return peerRef{}, fmt.Errorf("%w: %q is not in this call", ErrPeerUnknown, ref)
}

func peerMatches(q, norm string, isHex bool, r peerRef) bool {
	if q == r.peerID {
		return true
	}
	if r.displayName != "" && strings.EqualFold(q, r.displayName) {
		return true
	}
	if isHex {
		fpNorm := normalizeFingerprint(r.fingerprint)
		if strings.HasPrefix(fpNorm, norm) {
			return true
		}
	}
	return false
}

// peerInfoFingerprint derives the fingerprint of a roster entry.
func peerInfoFingerprint(p protocol.PeerInfo) string {
	raw, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return ""
	}
	return identity.FingerprintFromPublic(ed25519.PublicKey(raw)).String()
}

// statementFingerprint derives the fingerprint a session statement claims, without
// trusting it. It is used only to file a deferred offer under the right identity;
// the offer is authenticated normally when it is replayed.
func statementFingerprint(stmt *security.SessionStatement) string {
	if stmt == nil || len(stmt.IssuerPublicKey) != ed25519.PublicKeySize {
		return ""
	}
	return identity.FingerprintFromPublic(ed25519.PublicKey(stmt.IssuerPublicKey)).String()
}

// normalizeFingerprint strips the grouping characters and lowercases the result.
func normalizeFingerprint(s string) string {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', ':', '-', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
	return strings.ToLower(clean)
}

func isHexString(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
