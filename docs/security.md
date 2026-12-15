# voxen — Security Properties and Limitations

This document states exactly what voxen protects, what it does not, and what has
actually been implemented and tested in the current build. It is normative: if a
claim here is not backed by code and a test, the claim is wrong and must be
removed.

**Current build: phase 8 (production readiness), v0.1.0. Linux is verified end to
end; macOS and Windows compile and pass CI but have not been run on real hardware.**

Implemented and tested end to end:

- Ed25519 identity, signed session statements, replay protection, roster
  authentication (phase 1).
- **Real Pion WebRTC sessions with the identity-to-DTLS binding enforced at
  runtime**, carrying Opus audio between two processes (phase 3).
- A self-hosted WebSocket signaling server and client that relay SDP and ICE
  (phase 4).
- A full media mesh with real microphone capture and speaker playback, speaking
  indicators and per-peer mute (phases 2 and 6).
- **Creator-signed admission and removal.** The person who started the call can
  remove a participant, and the decision is enforced on every machine. The same
  decision is what lets two people who joined with one code trust each other
  without a separate fingerprint comparison.

What this means concretely: a two-peer call works, and so does a three-peer call
from a single shared code. The security claim is backed by executable tests rather
than documentation. `TestTwoPeerAuthenticatedSession` negotiates two live
PeerConnections, completes the binding and passes audio.
`TestMaliciousRelayCannotSubstituteFingerprint` and its siblings attack that path
and are rejected. `TestRealBinariesOneCodeAdmissionAndRemoval` drives three real
daemons through one code, a removal and a re-admission.

**Audio capture and playback are real.** Microphone input is encoded with Opus and
sent only over the authenticated DTLS-SRTP path; incoming peer audio is decoded and
mixed to the speaker. `TestRealCallCarriesAudio` runs two daemons with real devices
and asserts that frames move in both directions, which cannot happen unless the
identity binding completed first.

---

## 1. Threat model

### In scope

| Adversary | Capability | What voxen must prevent |
|---|---|---|
| Malicious signaling server | Read, drop, reorder, forge, replay all control messages | Inserting itself into the media path; admitting an unverified peer; replaying old control state |
| Network attacker | Observe, inject, replay UDP (including DTLS handshake) | Reading or injecting media; substituting a DTLS endpoint |
| Malicious room participant | Hold a valid identity, send arbitrary control messages | Impersonating another participant; injecting audio into another peer's session |
| Other local users | Run processes on the same machine | Reading keys, driving the daemon, reading the trust store |
| Curious peer | Legitimate participant | Reading media not addressed to it |

### Out of scope

- A compromised local account or a keylogger. Identity protection ends at the
  filesystem and the local OS.
- A compromised audio device or kernel driver.
- Traffic analysis of call metadata (who called whom, when, packet timing) by
  an observer on the signaling path or the network. Voice activity can be
  inferred from packet timing **even with DTX disabled**.
- Availability. A signaling server can always deny service.
- Hardware attestation. A software identity says nothing about the machine.

---

## 2. Identity

- **Algorithm:** Ed25519 (`crypto/ed25519`). No custom cryptography anywhere in
  the codebase. Fingerprints are SHA-256 over the 32-byte public key.
- **Display form:** 64 hex characters in 16 groups of four, uppercase. Parsing
  accepts spaces, colons, hyphens and mixed case so operators can copy the form
  their peer read out.
- **Storage:** `<config dir>/identity.json`, `0600`, written through a temporary
  file, `fsync`, then rename. The daemon refuses to load a key file with looser
  permissions on Unix.
- **Optional encryption at rest:** when `VOXEN_KEY_PASSPHRASE` is set, the 32-byte
  seed is sealed with XChaCha20-Poly1305 under a 32-byte key derived with
  scrypt (N=2^15, r=8, p=1, 16-byte salt, 24-byte nonce). Public key,
  fingerprint and creation timestamp are authenticated as associated data, so an
  attacker with write access cannot swap key material between files.
- **Passphrase handling:** read from the environment only. There is no
  `--passphrase` flag, because command line arguments are visible in process
  listings, and no hidden prompt, because a daemon has no terminal and a hidden
  prompt is not auditable. The trade-off — environment variables can be visible
  to the same user's other processes on some platforms — is reported by
  `voxen doctor`.
- **Creation is not silent rotation:** `voxen init` refuses to overwrite an
  existing identity. Rotation requires `--force` and prints the retired
  fingerprint.

### Rotation and revocation

- **Identity rotation** (`voxen init --force`) generates a new key pair. Every peer
  must re-verify the new fingerprint; the old fingerprint is reported so it can
  be recorded. There is no automatic trust propagation — that is intentional.
- **Peer revocation** (`voxen revoke <fingerprint>`) sets a sticky `revoked`
  level. A revoked peer is refused even if it would otherwise be unverified, and
  its record is retained rather than deleted so audit history survives and the
  key cannot silently reappear as merely unverified.
- **Session statements** are short-lived (2 minutes by default) and bound to one
  room, one session and one DTLS certificate, so a leaked statement has a small
  window and no cross-session use.

---

## 3. Trust and admission

voxen's central rule: **a peer may only receive media after its fingerprint has
been verified out of band and its negotiated DTLS certificate has been bound to
that fingerprint.**

- The trust store (`trust.json`, `0600`) is the only source of admission. A peer
  introduced by the signaling server is recorded as `unverified` at most.
- Trust is anchored on the **fingerprint**, the same way SSH anchors on a host
  key. `voxen verify <fingerprint>` can therefore be run before the peer has ever
  been seen: it records a *pin*. The key presented during the first session must
  hash to that fingerprint (`TrustStore.BindKey`), or the call is refused. A
  different key never takes over a pinned fingerprint, because it hashes to a
  different value and gets its own unverified record.
- A pin is displayed as `fingerprint only` by `voxen trust` until a key is bound;
  after binding the entry carries the key and the column shows `key`.
- If the key was already observed, `voxen verify` verifies the key directly and
  the stored key must still match the anchor fingerprint (checked on load, so a
  hand-edited trust store is rejected).
- The room state machine marks an unverified peer as `failed` with an explicit
  reason and never transitions it to `connected`.
- `security.require_verified_peers: false` is rejected at configuration load.
  There is no supported way to disable identity verification.
- Room rosters are signed by the room administrator's Ed25519 key. A joining peer
  must present a roster that (a) verifies under the pinned administrator key,
  (b) is current and within its validity window, (c) has a sequence number not
  lower than the last applied, (d) lists the peer itself, and (e) contains no
  duplicate keys.
- Admission and removal are creator-signed decisions, not server actions. The
  creator signs `room_id | action | target_key | sequence | issued_at` with its
  Ed25519 key; every participant verifies the signature against the creator key it
  obtained from the shared code before acting. The sequence number is per target
  identity, so a replayed admit cannot undo a later removal. The signaling server
  relays the bytes but cannot produce a valid decision, so it cannot admit itself
  or remove a participant.

---

## 4. The identity-to-DTLS binding

This is the mechanism that makes "end-to-end encrypted" meaningful despite an
untrusted signaling server.

1. Each peer generates a DTLS certificate (Pion) and computes its SHA-256.
2. It builds a `SessionStatement`:

   ```
   version | room_id | session_id | ed25519_pubkey | sha256(dtls_cert)
          | 16-byte nonce | issued_at | expires_at
   ```

   encoded deterministically with a domain-separation prefix
   (`voxen/v1/session-statement`) and signed with its Ed25519 key.
3. The statement and signature travel with the SDP offer/answer. The signaling
   server relays them opaquely.
4. The receiver verifies: signature → issuer == the roster/trust identity for
   this peer → room and session match → within lifetime and clock skew →
   nonce not seen → issue time not older than the last accepted statement from
   this key.
5. After the DTLS handshake, the receiver hashes the **negotiated** certificate
   and requires an exact match with the signed fingerprint. Only then is audio
   attached.

A signaling server can rewrite the SDP fingerprint, but then the signature check
fails. It can relay the correct statement and terminate DTLS itself with a
different certificate, but then the DTLS bind fails. It cannot produce a
statement signed by a peer key it does not hold.

**Tested in this build** (`internal/security`, `tests/security`):

| Scenario | Test |
|---|---|
| Valid statement and binding accepted | `TestSessionStatementHappyPath` |
| Modified SDP fingerprint rejected | `TestModifiedSDPFingerprintRejected`, `TestModifiedFingerprintIsRejected` |
| Statement from an unexpected identity rejected | `TestStatementFromUnexpectedIssuerRejected`, `TestInvalidIdentityIsRejected` |
| Expired / future statement rejected | `TestStatementExpiryAndFuture` |
| Cross-room / cross-session replay rejected | `TestStatementRejectsRoomAndSessionMismatch` |
| Overlong validity window rejected | `TestStatementRejectsOverlongLifetime` |
| Exact replay rejected | `TestReplayGuardRejectsExactReplay`, `TestReplayIsRejected` |
| Older statement (rollback) rejected | `TestReplayGuardRejectsRollback` |
| Replay guard bounded under load | `TestReplayGuardIsBounded` |
| Canonical encoding deterministic and domain-separated | `TestCanonicalEncodingIsStableAndDomainSeparated` |
| Forged administrator roster rejected | `TestRoomMembershipRejectsForgedAdmin` |
| Roster rollback rejected | `TestRoomMembershipSequenceRollback`, `TestApplyRosterRejectsRollbackAndForgery` |
| Non-member admission rejected | `TestRoomMembershipVerification` |
| Unverified peer never connected | `TestUnverifiedPeerIsNotConnected` |
| Fingerprint pin binds only the matching key | `TestFingerprintPinThenBind` |
| Revoked pin cannot be completed | `TestRevokedPinCannotBeBound` |
| Observation never downgrades trust | `TestObserveDoesNotDowngradeOrRebind` |
| Hand-edited trust store key/fingerprint mismatch rejected | `TestTrustStoreRejectsFingerprintKeyMismatch` |

### Runtime binding tests (phase 3, executed against live Pion sessions)

These run real DTLS handshakes over real UDP, not mocks:

| Scenario | Test | File |
|---|---|---|
| Two peers negotiate, bind, and exchange audio | `TestTwoPeerAuthenticatedSession` | `internal/media` |
| Each side binds the peer's actual certificate, not its own | `TestTwoPeerAuthenticatedSession` | `internal/media` |
| Media is refused before authentication returns | `TestAudioRefusedBeforeAuthentication` | `internal/media` |
| Statement signed by an unexpected identity rejected | `TestForgedStatementRejected` | `internal/media` |
| SDP fingerprint rewritten by a relay rejected | `TestRewrittenSDPFingerprintRejected`, `TestMaliciousRelayCannotSubstituteFingerprint` | `internal/media`, `tests/integration` |
| Statement replay rejected after a successful use | `TestReplayedStatementRejected`, `TestSecondUseOfSameStatementIsReplay` | `internal/media` |
| A tampering attempt does not burn the honest nonce | `TestRejectedTamperDoesNotBurnNonce` | `internal/media` |
| Full path: real signaling server, two clients, audio flows | `TestSignalingRelayAndDirectMedia` | `tests/integration` |
| Cross-room SDP injection not delivered | `TestSignalingRelayRejectsCrossRoomInjection` | `tests/integration` |
| Server cannot be spoofed via the `from` field | `TestServerAssignsFromAndIgnoresSpoof` | `tests/integration` |
| Selected ICE path is not relayed | `TestStatsShowDirectPath` | `internal/media` |

The nonce-burning case is worth calling out. The replay guard commits a nonce
only after the statement's signature **and** the SDP fingerprint both verify. An
earlier ordering let a relay rewrite the SDP, have the offer rejected, and thereby
poison the genuine offer as a replay — turning a failed attack into a denial of
service. `TestRejectedTamperDoesNotBurnNonce` now pins that behaviour.

**Not yet tested:** behaviour across real NAT, packet loss, and ICE restart under
network change. Those need the multi-host harness in phase 8.

---

## 5. Media encryption

Once negotiated, audio is carried in SRTP with keys derived from the DTLS
handshake (DTLS-SRTP), which is what WebRTC mandates. voxen never implements a
cipher itself.

- The required path is `AES-128-CM` / AEAD SRTP profiles negotiated by Pion.
- cleartext SDP carries no media and no key material beyond the DTLS
  fingerprint, which is authenticated separately as described above.
- RTCP feedback (NACK, PLI, REMB) is multiplexed and protected by SRTCP.
- There is no fallback to plain RTP and no code path that disables DTLS.

---

## 6. Direct connectivity, no relay

- ICE uses host candidates and the configured STUN servers (maximum four) to
  discover public addresses.
- **TURN is not implemented.** The configuration schema has no TURN field, and an
  unknown `turn_servers` key fails validation (`TestParseRejectsTurnAndRelayConfig`).
- If no direct path succeeds within `network.ice_timeout_ms`, the session fails
  with `media: no direct peer-to-peer path; voxen does not relay media through
  TURN: no working candidate pair within <timeout>`. The timeout is honoured from
  configuration, not hardcoded, and the failure is surfaced per peer with the
  reason rather than as a generic error. It does not degrade silently.

  Covered by `TestNoDirectPathIsReportedSpecifically`, which asserts both the
  error identity and that the configured timeout was actually applied, and by
  `TestNoDirectPathSurfacesToTheUser` at the daemon boundary.
- Consequence: peers behind symmetric NAT on both sides may not be able to call
  each other. This is a deliberate property, not a bug.

The selected ICE pair is reported through session stats, and the `Relayed` field
asserts that no relay was used, so a future regression that reintroduces TURN is
detectable.

---

## 7. Local attack surface

| Surface | Protection |
|---|---|
| IPC socket | `0600` in a `0700` directory; same-UID peer credential check per connection |
| Windows pipe | security descriptor: current user, SYSTEM, Administrators; network access denied |
| Key files | `0600`, atomic write, permission check on load |
| Trust store | `0600`, atomic write, permission check on load |
| Config | `0600`; rejected invalid/unsafe values |
| IPC framing | 1 MiB cap, JSON only, version checked, request IDs correlated |
| Process arguments | no secrets are accepted on the command line |
| Logs | structured; never include key material, session keys or full SDP |

A second daemon cannot hijack a live endpoint: starting a daemon while another
holds the socket fails with "already in use", and a stale socket is removed only
after confirming nobody is listening (`TestSecondDaemonIsRefused`).

---

## 8. Known limitations (explicit)

1. **Linux is the only verified platform.** Microphone capture, speaker playback,
   systemd supervision and the full CLI flow are tested on Linux. macOS and Windows
   build and pass their CI jobs, but the audio backends have not been run on real
   hardware. Treat those as experimental.
2. **macOS microphone permission is not requested by the daemon.** A headless
   daemon cannot show the TCC prompt, so a macOS build may capture silence until the
   permission is granted by another route. The bundle packaging and permission
   preflight are not part of this release.
3. **Metadata is public to the signaling server:** room IDs, participant
   identities, IP addresses observed by the server, display names, and call timing.
   voxen does not attempt metadata privacy.
4. **Packet timing reveals speech activity** even with Opus DTX enabled.
5. **Passphrase via environment** can be visible to same-user processes on some
   platforms. `voxen doctor` warns.
6. **No forward secrecy beyond the DTLS session.** Each call has fresh DTLS keys,
   but a compromise of the long-term Ed25519 key allows impersonation in future
   sessions (not decryption of past media). There is no post-compromise
   security signal.
7. **Group calls are a full mesh** capped at 16 (default 5). A participant can
   observe that a call exists and who is in it.
8. **Removal is enforced at the media layer, not by the server.** A removed peer
   keeps its signaling connection and can still send control messages; it gets no
   audio, because every participant refuses to negotiate with a denied identity.
   It also leaves the call on its own machine, but a modified client could ignore
   that. Rejoining requires the creator to admit it again.
9. **Service supervision is verified on systemd only.** The launchd and Task
   Scheduler units are generated and content-tested, but have not been run under
   the real supervisor.
10. **Echo cancellation and noise suppression require the opt-in `speex` build.**
    Release binaries include them; a default `go build` reports them as
    unavailable rather than pretending. A user on speakers rather than a headset
    will hear echo in a build without the backend.
11. **No TURN or relay fallback.** Two symmetric NATs cannot connect. The supported
    answer is a private overlay (Tailscale or WireGuard) with
    `network.interface_filter`.
12. **No independent audit.** The protocol and implementation have not been
    reviewed by a third party. The test matrix above is the current evidence.

---

## 9. Reporting a vulnerability

Do not open a public issue for a security defect. Send a description and, where
possible, a minimal reproduction to the maintainers through the project's private
security contact. Include the build phase reported by `voxen version`.
