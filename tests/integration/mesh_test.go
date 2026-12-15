package integration_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// meshEnv is a set of independent voxen profiles plus a signaling server, driven
// entirely through the real binaries. It exists because the room orchestration
// bugs so far only appeared at this level: an in-process test shares the trust
// store and the socket, so it cannot catch a stale-config or stale-binary
// problem.
type meshEnv struct {
	t          *testing.T
	root       string
	hush       string
	hushd      string
	signalAddr string
	signalCmd  *exec.Cmd
	signalLog  *syncBuffer
}

func newMeshEnv(t *testing.T) *meshEnv {
	t.Helper()
	binDir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	build := func(name, pkg string) string {
		out := filepath.Join(binDir, name+suffix)
		cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, data)
		}
		return out
	}
	e := &meshEnv{
		t:     t,
		root:  t.TempDir(),
		hush:  build("voxen", "github.com/s4chdev/voxen/cmd/voxen"),
		hushd: build("voxend", "github.com/s4chdev/voxen/cmd/voxend"),
	}
	e.startSignaling()
	return e
}

func (e *meshEnv) startSignaling() {
	e.t.Helper()
	sigBin := filepath.Join(filepath.Dir(e.hush), "voxen-signal")
	if runtime.GOOS == "windows" {
		sigBin += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", sigBin, "github.com/s4chdev/voxen/cmd/voxen-signal")
	if data, err := cmd.CombinedOutput(); err != nil {
		e.t.Fatalf("build signaling: %v\n%s", err, data)
	}

	log := &syncBuffer{}
	proc := exec.Command(sigBin, "-listen", "127.0.0.1:0")
	proc.Stdout = log
	proc.Stderr = log
	if err := proc.Start(); err != nil {
		e.t.Fatalf("start signaling: %v", err)
	}
	e.signalCmd = proc
	e.signalLog = log

	// The server prints its bound address because port 0 was requested.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out := log.String()
		for _, line := range strings.Split(out, "\n") {
			if i := strings.Index(line, "addr=127.0.0.1:"); i >= 0 {
				rest := line[i+len("addr="):]
				if j := strings.IndexAny(rest, " \""); j > 0 {
					rest = rest[:j]
				}
				e.signalAddr = rest
				e.t.Cleanup(func() {
					if proc.Process != nil {
						_ = proc.Process.Kill()
						_, _ = proc.Process.Wait()
					}
				})
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	e.t.Fatalf("signaling server did not report an address:\n%s", log.String())
}

func (e *meshEnv) wsURL() string { return "ws://" + e.signalAddr + "/ws" }

// profile is one isolated voxen home directory.
type meshProfile struct {
	name      string
	configDir string
	stateDir  string
	runDir    string
}

func (e *meshEnv) newProfile(name string) *meshProfile {
	base := filepath.Join(e.root, name)
	p := &meshProfile{
		name:      name,
		configDir: filepath.Join(base, "config"),
		stateDir:  filepath.Join(base, "state"),
		runDir:    filepath.Join(base, "run"),
	}
	for _, d := range []string{p.configDir, p.stateDir, p.runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			e.t.Fatal(err)
		}
	}
	return p
}

func (p *meshProfile) env() []string {
	return append(os.Environ(),
		"VOXEN_CONFIG_DIR="+p.configDir,
		"VOXEN_STATE_DIR="+p.stateDir,
		"VOXEN_RUNTIME_DIR="+p.runDir,
		"VOXEN_KEY_PASSPHRASE=",
	)
}

func (p *meshProfile) configPath() string { return filepath.Join(p.configDir, "config.yaml") }

// run executes the CLI for this profile.
func (e *meshEnv) run(p *meshProfile, args ...string) (string, string, int) {
	e.t.Helper()
	cmd := exec.Command(e.hush, args...)
	cmd.Env = p.env()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		e.t.Fatalf("run %v: %v", args, err)
	}
	return stdout.String(), stderr.String(), code
}

func (e *meshEnv) mustRun(p *meshProfile, args ...string) string {
	e.t.Helper()
	out, errOut, code := e.run(p, args...)
	if code != 0 {
		e.t.Fatalf("%s %v failed (%d)\nstdout: %s\nstderr: %s", p.name, args, code, out, errOut)
	}
	return out
}

// initProfile creates identity and config, then points it at the test server.
func (e *meshEnv) initProfile(p *meshProfile) {
	e.t.Helper()
	e.mustRun(p, "init", "--name", p.name)
	e.pointAtSignaling(p)
}

// pointAtSignaling rewrites the signaling URL in an existing config.
func (e *meshEnv) pointAtSignaling(p *meshProfile) {
	e.t.Helper()
	raw, err := os.ReadFile(p.configPath())
	if err != nil {
		e.t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "url:") &&
			strings.Contains(line, "ws") && !strings.Contains(lines[i], "signaling") {
			// Only rewrite within the signaling block; the audio block has no
			// url key, so the first match is correct.
			indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
			lines[i] = indent + "url: " + e.wsURL()
			break
		}
	}
	if err := os.WriteFile(p.configPath(), []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// fingerprint returns the profile's own fingerprint via the CLI.
func (e *meshEnv) fingerprint(p *meshProfile) string {
	e.t.Helper()
	out := e.mustRun(p, "--json", "identity")
	var id struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(out), &id); err != nil {
		e.t.Fatalf("identity json: %v\n%s", err, out)
	}
	if id.Fingerprint == "" {
		e.t.Fatalf("no fingerprint for %s", p.name)
	}
	return id.Fingerprint
}

// startDaemon launches voxend in the foreground for a profile.
func (e *meshEnv) startDaemon(p *meshProfile) {
	e.t.Helper()
	log := &syncBuffer{}
	cmd := exec.Command(e.hushd, "--foreground", "--config", p.configPath())
	cmd.Env = p.env()
	cmd.Stdout = log
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		e.t.Fatalf("start %s daemon: %v", p.name, err)
	}
	e.t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		if e.t.Failed() {
			e.t.Logf("%s daemon log:\n%s", p.name, log.String())
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, code := e.run(p, "status"); code == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("%s daemon did not become ready:\n%s", p.name, log.String())
}

// peerList decodes "voxen --json peers".
func (e *meshEnv) peerList(p *meshProfile) []struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Fingerprint string `json:"fingerprint"`
	Verified    bool   `json:"verified"`
	Connection  string `json:"connection"`
	Direct      bool   `json:"direct"`
	LastError   string `json:"last_error"`
} {
	e.t.Helper()
	out := e.mustRun(p, "--json", "peers")
	var res struct {
		Peers []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			Fingerprint string `json:"fingerprint"`
			Verified    bool   `json:"verified"`
			Connection  string `json:"connection"`
			Direct      bool   `json:"direct"`
			LastError   string `json:"last_error"`
		} `json:"peers"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		e.t.Fatalf("peers json: %v\n%s", err, out)
	}
	return res.Peers
}

// TestRealBinariesFormMesh is the acceptance test for room orchestration, run
// against the actual executables.
//
// It covers the full user journey: init, verify, start, create, join, peers,
// leave. Every step goes through the CLI the user would type.
func TestRealBinariesFormMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs real binaries")
	}
	e := newMeshEnv(t)

	alice := e.newProfile("alice")
	bob := e.newProfile("bob")
	e.initProfile(alice)
	e.initProfile(bob)

	aliceFP := e.fingerprint(alice)
	bobFP := e.fingerprint(bob)
	if aliceFP == bobFP {
		t.Fatal("distinct profiles share a fingerprint")
	}

	// Daemons start BEFORE verification, which is the situation that used to
	// fail: the daemon cached the trust store at startup.
	e.startDaemon(alice)
	e.startDaemon(bob)

	e.mustRun(alice, "verify", bobFP, "--name", "bob", "--note", "read over the phone")
	e.mustRun(bob, "verify", aliceFP, "--name", "alice", "--note", "read over the phone")

	roomOut := e.mustRun(alice, "--json", "call")
	var created struct {
		ShareCode string `json:"code"`
	}
	if err := json.Unmarshal([]byte(roomOut), &created); err != nil {
		t.Fatalf("create json: %v\n%s", err, roomOut)
	}
	if created.ShareCode == "" {
		t.Fatalf("call produced no share code: %s", roomOut)
	}
	t.Logf("share code: %s", created.ShareCode)

	// The code is the whole handshake: no fingerprint exchange, and the joiner
	// verifies it against the caller's key before any audio flows.
	e.mustRun(bob, "join", created.ShareCode)

	// Both sides must reach a connected, verified, direct peer.
	waitForConnected(t, e, alice, "alice")
	waitForConnected(t, e, bob, "bob")

	for _, p := range []*meshProfile{alice, bob} {
		peers := e.peerList(p)
		if len(peers) != 1 {
			t.Fatalf("%s sees %d peers, want 1: %+v", p.name, len(peers), peers)
		}
		peer := peers[0]
		if !peer.Verified {
			t.Fatalf("%s: peer not verified", p.name)
		}
		if !peer.Direct {
			t.Fatalf("%s: peer connected without a direct path: %+v", p.name, peer)
		}
	}

	// Bob leaving must clear alice's peer list.
	e.mustRun(bob, "leave")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if len(e.peerList(alice)) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("alice still sees peers after bob left: %+v", e.peerList(alice))
}

func waitForConnected(t *testing.T, e *meshEnv, p *meshProfile, label string) {
	t.Helper()
	// Generous: three daemons, a shared signaling server and the race detector make
	// a mesh slower than a two-peer call, and a timeout here reports a product
	// failure for what is really test scheduling.
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		peers := e.peerList(p)
		if len(peers) == 1 && peers[0].Connection == "connected" {
			return
		}
		if len(peers) == 1 && peers[0].Connection == "failed" {
			t.Fatalf("%s peer failed: %s", label, peers[0].LastError)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s never connected; peers: %+v", label, e.peerList(p))
}

// TestRealBinariesRefuseUnverifiedPeer is the negative counterpart: without
// out-of-band verification, the mesh must not form.
func TestRealBinariesRefuseWrongCode(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs real binaries")
	}
	e := newMeshEnv(t)

	alice := e.newProfile("alice")
	bob := e.newProfile("bob")
	e.initProfile(alice)
	e.initProfile(bob)
	e.startDaemon(alice)
	e.startDaemon(bob)

	roomOut := e.mustRun(alice, "--json", "call")
	var created struct {
		ShareCode string `json:"code"`
	}
	if err := json.Unmarshal([]byte(roomOut), &created); err != nil {
		t.Fatal(err)
	}

	// Change one character of the check portion. The room portion still resolves to
	// a live call, so the server will accept the join; what must fail is the identity
	// check, which is the part that stops a substituted caller being accepted.
	parts := strings.Split(created.ShareCode, "-")
	if len(parts) != 3 {
		t.Fatalf("unexpected code shape: %q", created.ShareCode)
	}
	check := []byte(parts[2])
	if check[0] == 'A' {
		check[0] = 'B'
	} else {
		check[0] = 'A'
	}
	wrong := parts[0] + "-" + parts[1] + "-" + string(check)

	_, errOut, code := e.run(bob, "join", wrong)
	if code == 0 {
		t.Fatalf("joining with a wrong code succeeded; the identity check is not enforced")
	}
	if !strings.Contains(errOut, "does not match") {
		t.Fatalf("a wrong code failed without explaining the identity mismatch: %s", errOut)
	}

	// The refusal is the assertion. A refused join also leaves the caller's daemon
	// distrusting that participant, which is deliberate: retrying a wrong code must
	// not be silent, or the check could be brute-forced.
	//
	// Recovering the room with a different participant is covered by
	// TestRealBinariesFormMesh; mixing both claims here made the failure modes
	// indistinguishable.
	if peers := e.peerList(alice); len(peers) > 0 {
		for _, peer := range peers {
			if peer.Connection == "connected" && peer.Fingerprint == mustFingerprint(t, e, bob) {
				t.Fatalf("alice connected to the peer that presented the wrong code: %+v", peer)
			}
		}
	}
}

// mustFingerprint returns a profile's own fingerprint.
func mustFingerprint(t *testing.T, e *meshEnv, p *meshProfile) string {
	t.Helper()
	return e.fingerprint(p)
}

// TestRealBinariesOneCodeAdmissionAndRemoval is the acceptance test for call
// moderation and for the single-code three-person call.
//
// Unlike TestRealBinariesThreePeerMesh, no fingerprints are compared out of band:
// the creator's signed admission is the only thing that authorises two joiners to
// talk to each other. The test then removes one participant and checks that the
// removal took effect on every machine, and that admitting them again lets them
// rejoin with the same code.
func TestRealBinariesOneCodeAdmissionAndRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs real binaries")
	}
	e := newMeshEnv(t)

	names := []string{"alice", "bob", "carol"}
	profiles := make([]*meshProfile, len(names))
	for i, name := range names {
		p := e.newProfile(name)
		e.initProfile(p)
		profiles[i] = p
	}
	for _, p := range profiles {
		e.startDaemon(p)
	}
	carolFP := e.fingerprint(profiles[2])

	var created struct {
		ShareCode string `json:"code"`
	}
	if err := json.Unmarshal([]byte(e.mustRun(profiles[0], "--json", "call")), &created); err != nil {
		t.Fatal(err)
	}
	if created.ShareCode == "" {
		t.Fatal("call did not return a share code")
	}
	for _, p := range profiles[1:] {
		e.mustRun(p, "join", created.ShareCode)
	}

	// Every participant must reach both others with no manual verification.
	waitForMesh(t, e, profiles, 2, 45*time.Second)

	// A participant who did not start the call cannot remove anyone.
	if _, stderr, code := e.run(profiles[1], "remove", names[0]); code == 0 {
		t.Fatalf("a non-creator removed the host\nstdout: %s", stderr)
	}

	// The creator removes carol. Both remaining participants must drop her.
	e.mustRun(profiles[0], "remove", carolFP)
	waitForMesh(t, e, profiles[:2], 1, 20*time.Second)
	waitForPeerCount(t, e, profiles[2], 0, 20*time.Second)
	if status := e.roomInCall(profiles[2]); status {
		t.Fatal(errors.New("the removed participant still reports being in the call"))
	}
	// The removed person must learn why, not just see an empty call.
	if note := e.roomNote(profiles[2]); !strings.Contains(note, "removed by the host") {
		t.Fatalf("removed participant got no explanation, note=%q", note)
	}

	// Admitting her again and rejoining with the same code restores the mesh.
	e.mustRun(profiles[0], "admit", carolFP)
	e.mustRun(profiles[2], "join", created.ShareCode)
	waitForMesh(t, e, profiles, 2, 45*time.Second)
}

// waitForMesh waits until every profile reports want connected, direct peers.
func waitForMesh(t *testing.T, e *meshEnv, profiles []*meshProfile, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		allGood := true
		for _, p := range profiles {
			peers := e.peerList(p)
			if len(peers) != want {
				allGood = false
				continue
			}
			for _, peer := range peers {
				if peer.Connection != "connected" || !peer.Direct {
					allGood = false
				}
			}
		}
		if allGood {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, p := range profiles {
		t.Logf("%s peers: %+v", p.name, e.peerList(p))
	}
	t.Fatalf("mesh did not settle at %d peers per participant", want)
}

// waitForPeerCount waits until a profile reports exactly n peers.
func waitForPeerCount(t *testing.T, e *meshEnv, p *meshProfile, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if len(e.peerList(p)) == n {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s reports %d peers, want %d: %+v", p.name, len(e.peerList(p)), n, e.peerList(p))
}

// roomInCall reports whether the profile's daemon thinks it is in a call.
func (e *meshEnv) roomInCall(p *meshProfile) bool {
	e.t.Helper()
	out := e.mustRun(p, "--json", "status")
	var res struct {
		Room struct {
			InRoom bool `json:"in_room"`
		} `json:"room"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		e.t.Fatalf("status json: %v\n%s", err, out)
	}
	return res.Room.InRoom
}

// roomNote returns the explanation attached to the profile's room state.
func (e *meshEnv) roomNote(p *meshProfile) string {
	e.t.Helper()
	out := e.mustRun(p, "--json", "status")
	var res struct {
		Room struct {
			Note string `json:"note"`
		} `json:"room"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		e.t.Fatalf("status json: %v\n%s", err, out)
	}
	return res.Room.Note
}

// TestRealBinariesThreePeerMesh proves the topology is a real full mesh: with
// three participants every pair must establish its own authenticated session,
// so each peer reports two direct connections.
//
// This is where a mesh differs from a star or an SFU: if the controller only
// wired new joiners to the creator, each peer would see one connection and this
// test would fail.
func TestRealBinariesThreePeerMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs real binaries")
	}
	e := newMeshEnv(t)

	names := []string{"alice", "bob", "carol"}
	profiles := make([]*meshProfile, len(names))
	for i, name := range names {
		p := e.newProfile(name)
		e.initProfile(p)
		profiles[i] = p
	}

	// Collect fingerprints while the profiles are offline, then start every
	// daemon, then verify pairwise. "voxen verify" writes through the daemon
	// because the daemon owns the trust store, so the order matters.
	fps := make([]string, len(profiles))
	for i, p := range profiles {
		fps[i] = e.fingerprint(p)
	}
	for _, p := range profiles {
		e.startDaemon(p)
	}
	for i, p := range profiles {
		for j := range profiles {
			if i == j {
				continue
			}
			e.mustRun(p, "verify", fps[j], "--name", names[j])
		}
	}

	var created struct {
		ShareCode string `json:"code"`
	}
	if err := json.Unmarshal([]byte(e.mustRun(profiles[0], "--json", "call")), &created); err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles[1:] {
		e.mustRun(p, "join", created.ShareCode)
	}

	// Every peer must reach two connected, direct peers.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		allGood := true
		for _, p := range profiles {
			peers := e.peerList(p)
			if len(peers) != 2 {
				allGood = false
				continue
			}
			for _, peer := range peers {
				if peer.Connection != "connected" || !peer.Direct {
					allGood = false
				}
				if peer.Connection == "failed" {
					t.Fatalf("%s peer failed: %s", p.name, peer.LastError)
				}
			}
		}
		if allGood {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}

	for _, p := range profiles {
		t.Logf("%s peers: %+v", p.name, e.peerList(p))
	}
	t.Fatal("three-peer mesh did not fully connect")
}
