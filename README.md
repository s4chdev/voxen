# voxen

Peer-to-peer, end-to-end encrypted voice calls from the terminal, for Linux,
Windows and macOS. One Go core, a background daemon, and a CLI you can script.

```
voxen init --name alice
voxen start
voxen call            # prints: 265P-DKJV-2AM9
```

On the other machine:

```
voxen join 265P-DKJV-2AM9
```

That is the whole setup. One code, read out or pasted. No fingerprint comparison,
no room IDs, no accounts.

### Calls between different networks

Same LAN works directly. Across networks it depends on NAT: voxen uses STUN to find a
public address and connects directly, with no relay. Two ordinary home routers usually
work; symmetric NAT on both sides does not, and the call says so rather than failing
silently.

The reliable answer is a private overlay. If both machines are on Tailscale or
WireGuard, restrict ICE to that interface and a cross-network call becomes a LAN call:

```yaml
network:
  interface_filter:
    - tailscale0
```

`voxen doctor` detects the interface and tells you this. Verified: filtering to
`tailscale0` reduces gathered candidates from 6 to 2, both on the overlay, and a
filtered session connects over it.

> **Build status: v0.1.0 — Linux is verified end to end.**
> Identity, the daemon, the CLI, the security state machines, a self-hosted
> signaling server, and **real WebRTC sessions with the Ed25519-to-DTLS binding
> enforced at runtime** are implemented and tested. A call carries Opus audio over
> a direct, authenticated SRTP path, and hostile-relay attacks are rejected by
> tests.
>
> Microphone capture and speaker playback work through miniaudio (PipeWire /
> PulseAudio on Linux, WASAPI on Windows, CoreAudio on macOS). `voxen status`
> reports live frame counters, so "is sound actually moving?" has a factual
> answer. Linux is verified end to end here; the Windows and macOS audio paths
> compile and pass CI but have not been run on real hardware, so treat those
> platforms as experimental.
>
> **One code forms the whole call.** The person who starts it is the host: they
> can `voxen remove` a participant and the removal is enforced on every machine,
> and `voxen admit` lets them back in. The host's signed admission is also what
> lets two joiners talk to each other without comparing fingerprints first.

---

## What works today

- `voxen init` — Ed25519 identity, `0600` key file with optional
  passphrase-based encryption, explicit trust store, validated YAML config.
- `voxen start` / `stop` / `restart` — background daemon or foreground mode,
  private Unix socket (`0600`, same-UID peer check) or Windows named pipe (ACL
  restricted to your account).
- `voxen status` / `peers` / `devices` / `config` / `logs` / `doctor` — honest
  state, including which subsystems are actually available.
- `voxen identity` / `verify` / `revoke` / `trust` — fingerprint display and
  out-of-band trust management.
- `voxen mute` / `unmute` — state tracked by the daemon.
- `voxen tui` — live call view: participants, connection state, whether the path is
  direct, RTT, packet loss, who is speaking, and live audio counters. Keys mute you
  or a selected participant. Closing it does not end the call.
- `voxen service install` / `status` / `uninstall` — supervision under systemd
  (user unit), launchd (LaunchAgent) or Task Scheduler, so calls survive a crash
  and start at login. Verified end to end on Linux.
- Security primitives: signed session statements with DTLS-fingerprint binding,
  deterministic canonical encodings, replay protection, administrator-signed
  room rosters with rollback rejection.
- **`voxen-signal`** — a self-hosted WebSocket signaling server (single binary,
  no database, never sees audio).
- **Two-peer encrypted media** — Pion WebRTC, Opus 48 kHz mono, direct SRTP, with
  the peer's Ed25519 identity bound to the DTLS certificate actually negotiated.
  Media is refused until that binding succeeds.
- **Room orchestration** — `voxen call`, `join`, `leave`, `peers`. The daemon
  maintains a full mesh: every participant has an independently authenticated
  session with every other one. A three-peer mesh formed from one code is covered
  by a test that drives the real binaries, and so is removal and re-admission.
- **Call moderation** — `voxen remove` (host only) drops a participant on every
  machine and denies them media until `voxen admit` lets them back in. Decisions
  are signed by the host's Ed25519 key, so the signaling server cannot forge them.
- **Real audio** — 48 kHz mono Opus over the authenticated session, with capture
  fanned out to every peer and peer audio mixed into the speaker. Mute keeps the
  RTP timeline alive by sending silence rather than stopping transmission.
- Tests: unit, IPC, daemon, CLI, process-level integration, security acceptance,
  and live two-peer negotiation, all clean under `-race`.

## What is not verified yet

| Feature | Status |
|---|---|
| macOS and Windows audio verified on real hardware | builds and passes CI; experimental until run on those hosts |
| macOS microphone permission prompt | not wired in the headless daemon |
| launchd and Windows supervision verified on real hardware | units generated and content-tested; unproven in practice |
| Echo cancellation and noise suppression | included in release binaries; needs the opt-in `speex` build from source |
| TURN / relay for symmetric NAT on both sides | not supported by design; use a private overlay |

---

## Install

**One line**, on Linux `amd64` or `arm64`:

```sh
curl -fsSL https://raw.githubusercontent.com/s4chdev/voxen/main/scripts/get.sh | sh
```

It resolves the latest release, verifies the published SHA-256, and installs to
`~/.local/bin` without root. Prefer to read before you run:

```sh
curl -fsSLO https://raw.githubusercontent.com/s4chdev/voxen/main/scripts/get.sh
less get.sh && sh get.sh
```

Options: `--version 0.1.1`, `--prefix /usr/local`, `--service`, `--force`,
`--dry-run`. Each release also attaches `get.sh`, so a pinned release can be
installed from its own copy.

**Before your first call you need a signaling server.** voxen never relays
audio, but peers have to find each other somehow. Run the included server on a
machine both sides can reach:

```sh
voxen-signal -listen 0.0.0.0:8080
```

Then point both machines at it when you create your identity:

```sh
voxen init --signaling ws://<server-host>:8080/ws
```

On one machine, `<server-host>` can be that machine's LAN address. `voxen doctor`
checks reachability and tells you what is wrong if the call cannot connect.

**From a release archive** (no package manager needed). Releases ship Linux
archives, built with echo cancellation and noise suppression:

```sh
tar -xzf voxen-<version>-linux-amd64.tar.gz
cd voxen-<version>-linux-amd64
./install.sh              # per-user, no root needed
voxen init --name you
```

`sudo ./install.sh` installs system-wide to `/usr/local/bin`. Each archive has a
`.sha256` file next to it; check it with `sha256sum -c`.

macOS and Windows are **experimental**: build from source, and expect the audio
backends to be unverified. On Windows, `.\voxen.exe install` installs into your
user directory.

**From source:**

```sh
make build                # bin/voxen, bin/voxend, bin/voxen-signal
./bin/voxen install --prefix ~/.local
```

The installer copies the binaries into one directory (the daemon must sit beside the
CLI), prints exactly which files it wrote, and tells you the one line to add to PATH
if needed. It never edits your shell profile.

| Command | What it does |
|---|---|
| `voxen install [--prefix P] [--service]` | Install binaries, optionally the supervisor too |
| `voxen uninstall` | Remove binaries; **keeps your identity and config** |
| `voxen uninstall --purge` | Also remove identity and config (asks first) |
| `voxen update` | Reports the installed version and how to upgrade |
| `voxen service install` | Supervisor only (systemd / launchd / Task Scheduler) |

Upgrading is the same one-liner, or `./install.sh --force` from a fresh archive:
binaries are replaced atomically, config and identity untouched, so peers keep
trusting you. `voxen update` prints the command and the installed version.

## Requirements

- Go 1.25 or newer, to build. A C toolchain for the default audio build: `gcc` and
  `libasound2-dev` on Linux, Xcode command line tools on macOS, MinGW-w64 or
  clang on Windows.
- Opus is pure Go, so no `libopus` install is needed.
- Echo cancellation and noise suppression are included in release binaries. Building
  them yourself needs `libspeexdsp-dev` and `-tags speex` (`make build-speex`); without
  that the features report as unavailable rather than pretending.
- `CGO_ENABLED=0` builds still work, with audio reported unavailable.

## Quick start

```sh
voxen init --name alice          # create identity + config
voxen start                      # start the daemon in the background
voxen status                     # see what is running and what is available
voxen service install            # optional: start at login, restart on crash
voxen identity                   # your fingerprint
voxen doctor                     # diagnostics, including honest gaps
voxen stop
```

With a passphrase-protected key:

```sh
export VOXEN_KEY_PASSPHRASE='a long passphrase'
voxen init --name alice --force   # rotates the key and encrypts it
voxen start                       # the daemon needs the same variable
```

Verifying a peer (this gates media once calls exist):

```sh
# Read the peer's fingerprint over a channel you already trust (in person,
# a signed message, a previous authenticated call), then record it:
voxen verify "C697 1DF6 ABDD 7317 B891 78DE FBB2 BF88 E21A 2469 9C7E 27F4 8EB1 090B 51E8 C1D9" \
     --name bob --note "read over the phone 2026-11-19"
voxen trust      # shows the pin, and later whether a key is bound to it
voxen revoke "C697 ..."
```

Trust is anchored on the fingerprint, like SSH host keys. You can pin a
fingerprint before ever connecting; the key that peer presents in the first
session must hash to it, or the call is refused.

## Commands

```
voxen init                       Create identity and configuration
voxen start [--foreground]       Start the daemon
voxen stop [--force]             Stop the daemon
voxen restart                    Restart the daemon
voxen status [-w]                Daemon, room, audio and capability state
voxen peers                      Participants and their trust/connection state
voxen devices                    Microphones and speakers
voxen config [--path]            Effective configuration (and "config reload")
voxen logs [-n N]                Daemon log tail
voxen doctor                     Diagnostics with actionable hints
voxen mute | unmute              Microphone state
voxen call | join | leave        Rooms and the one-code call
voxen admit | remove <peer>      Host-only: let someone back in, or drop them
voxen identity                   Local fingerprint
voxen verify <fp>                Verify a peer out of band
voxen trust | revoke <fp>        Inspect or revoke trust
voxen version                    Build and phase information
```

Global flags: `--json` for machine-readable output, `--config <path>`,
`--timeout <duration>`.

Exit codes: `0` ok, `1` error, `2` usage, `3` daemon unavailable,
`4` feature not in this build, `5` authentication/authorization failure.

## Configuration

Generated by `voxen init`; a commented reference is in
[`configs/config.example.yaml`](configs/config.example.yaml). Several entries are
security decisions and cannot be relaxed:

- `security.require_verified_peers` must be `true`.
- `audio.sample_rate` must be `48000` (the media profile normalises to 48 kHz mono).
- There is no TURN setting. `network.turn_servers` is rejected as an unknown key.
- `identity.file` and `daemon.socket` changes require a restart, not a reload.

Environment overrides for isolated profiles are documented in
[`internal/paths`](internal/paths/paths.go): `VOXEN_CONFIG_DIR`, `VOXEN_STATE_DIR`,
`VOXEN_RUNTIME_DIR`, `VOXEN_SOCKET`, `VOXEN_CONFIG`, `VOXEN_KEY_PASSPHRASE`.

## Security model, in one paragraph

voxen binds each peer's Ed25519 identity to the DTLS certificate that is actually
negotiated. A peer signs a short-lived, nonce-protected statement containing the
SHA-256 of its DTLS certificate; after the handshake the receiver hashes the
negotiated certificate and requires an exact match before any audio is attached.
The signaling server relays SDP and ICE but cannot forge that statement, so it
cannot insert itself into the media path. Media only goes to peers whose
fingerprint you verified out of band, or whom the call host admitted with a signed
decision; a fingerprint pin can be recorded before the peer is ever seen. The host
can remove a participant, and the signed removal is enforced on every machine.
There is no TURN and no relay fallback: if a direct path fails, the call fails
loudly. Full threat model, tested scenarios and known limitations:
[`docs/security.md`](docs/security.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Component boundaries, planes, data flow, cross-platform matrix |
| [docs/adr.md](docs/adr.md) | Ten architecture decision records with alternatives and consequences |
| [docs/security.md](docs/security.md) | Threat model, binding protocol, tested scenarios, limitations |
| [docs/protocol.md](docs/protocol.md) | Signaling wire protocol, handshake, rooms, errors |
| [docs/dependencies.md](docs/dependencies.md) | Every dependency, licence, and why it was chosen |
| [docs/plan.md](docs/plan.md) | Phase-by-phase plan with tests and exit criteria |

## Project layout

```
cmd/voxen/            CLI entry point
cmd/voxend/           daemon entry point
internal/
  audio/             platform-independent audio interfaces
  cli/               Cobra commands, rendering, process lifecycle
  config/            YAML schema and validation
  daemon/            request routing, diagnostics, capability reporting
  fsutil/            atomic private-file writes
  identity/          Ed25519 identity, key storage, trust store
  ipc/               local control protocol and platform transports
  logging/           slog configuration
  media/             media-plane contract and quality stats
  paths/             per-platform directory resolution
  room/              room state machine, admission, rosters
  security/          signed statements, DTLS binding, replay guard
  signaling/         control-plane wire protocol
  version/           build metadata
platform/            per-OS audio backends (phase 2)
server/signaling/    self-hosted signaling server (phase 4)
tests/integration/   process-level end-to-end tests
tests/security/      security acceptance scenarios
configs/ packaging/  example config and service units
```

## Licence

See [LICENSE](LICENSE). Dependencies and their licences are in
[docs/dependencies.md](docs/dependencies.md).
