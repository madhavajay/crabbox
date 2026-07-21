package lume

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	core "github.com/openclaw/crabbox/internal/cli"
)

func TestManagedSharedSessionsReuseHostAndGuardItsLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	const hostLeaseID = "cbx_shared_host"
	const hostName = "crabbox-shared-host"
	const machineID = "bHVtZS1zaGFyZWQtaG9zdA=="
	putVM(t, home, hostName, machineID)
	storageID, err := ensureLumeStorageIdentity(filepath.Join(home, ".lume"))
	must(t, err)
	cfg := configFor()
	immutableID, err := lumeVMImmutableID(cfg, lumeVM{Name: hostName, LocationName: "home"})
	must(t, err)
	hostKeyPath, _, err := core.EnsureTestboxKeyForConfig(cfg, hostLeaseID)
	must(t, err)
	writeLumeKnownHost(t, hostLeaseID, hostName, hostKey)
	hostServer := core.Server{
		CloudID:     hostName,
		ImmutableID: immutableID,
		Provider:    providerName,
		Status:      "ready",
		Labels: labels{
			"lease": hostLeaseID, "slug": "mac-one", "instance": hostName,
			"base": "crabbox-macos-golden", "storage": "home", "storage_exact": "true",
			"storage_id": storageID, "ssh_user": "lume", "ssh_port": "22",
			"work_root": "/Users/lume/crabbox", "state": "ready", "keep": "true",
			"lume_cpus": "8", "lume_memory": "16GB",
		},
	}
	must(t, core.ClaimLeaseForRepoProviderScopePondEndpoint(hostLeaseID, "mac-one", providerName, instanceScope(hostName), "", t.TempDir(), time.Hour, false, hostServer, core.SSHTarget{}))

	inventory := `[{"name":"crabbox-shared-host","os":"macOS","status":"running","ipAddress":"192.0.2.20","locationName":"home"}]`
	runner := &fake{responses: results{"get": {Stdout: inventory}, "ls": {Stdout: inventory}}}
	cfg.Lume.SharedHost = "mac-one"
	b := backendFor(cfg, runner)

	leases := make([]core.LeaseTarget, 0, 2)
	for i, leaseID := range []string{"cbx_shared_one", "cbx_shared_two"} {
		lease, err := b.Acquire(context.Background(), core.AcquireRequest{
			Repo:             core.Repo{Root: t.TempDir()},
			RequestedLeaseID: leaseID,
			RequestedSlug:    []string{"agent-one", "agent-two"}[i],
			Keep:             true,
		})
		must(t, err)
		if lease.Server.CloudID != hostName || lease.Server.ImmutableID != immutableID || lease.Server.Labels[sharedSessionLabel] != "true" || lease.Server.Labels[sharedHostLeaseLabel] != hostLeaseID {
			t.Fatalf("shared lease=%#v", lease)
		}
		if lease.Server.Labels["lume_cpus"] != "8" || lease.Server.Labels["lume_memory"] != "16GB" {
			t.Fatalf("shared sizing labels=%#v", lease.Server.Labels)
		}
		if lease.SSH.Key == hostKeyPath || !strings.Contains(lease.SSH.Key, leaseID) || !strings.Contains(lease.SSH.KnownHostsFile, hostLeaseID) {
			t.Fatalf("shared SSH target=%#v hostKey=%q", lease.SSH, hostKeyPath)
		}
		leases = append(leases, lease)
	}

	views, err := b.List(context.Background(), core.ListRequest{})
	must(t, err)
	if len(views) != 3 {
		t.Fatalf("views=%d want host plus two sessions: %#v", len(views), views)
	}

	callsBeforeGuard := len(runner.calls)
	err = b.ReleaseLease(context.Background(), core.ReleaseLeaseRequest{Lease: core.LeaseTarget{LeaseID: hostLeaseID, Server: hostServer}})
	want(t, err, "agent-one, agent-two")
	if len(runner.calls) != callsBeforeGuard {
		t.Fatalf("host guard touched Lume lifecycle: %#v", runner.calls[callsBeforeGuard:])
	}

	must(t, b.ReleaseLease(context.Background(), core.ReleaseLeaseRequest{Lease: leases[0]}))
	if _, ok, err := resolveLeaseClaimForProvider(leases[0].LeaseID); err != nil || ok {
		t.Fatalf("first shared claim remains ok=%v err=%v", ok, err)
	}
	if _, ok, err := resolveLeaseClaimForProvider(hostLeaseID); err != nil || !ok {
		t.Fatalf("host claim changed ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(leases[0].SSH.Key); !os.IsNotExist(err) {
		t.Fatalf("first shared key remains: %v", err)
	}
	if _, err := b.Resolve(context.Background(), core.ResolveRequest{ID: "agent-two", StatusOnly: true}); err != nil {
		t.Fatalf("second shared session became unusable: %v", err)
	}
	must(t, b.ReleaseLease(context.Background(), core.ReleaseLeaseRequest{Lease: leases[1]}))

	sshCalls := 0
	for _, call := range runner.calls {
		if call.Name == "/usr/bin/ssh" {
			sshCalls++
		}
		if len(call.Args) > 0 {
			switch call.Args[0] {
			case "clone", "set", "run", "stop", "delete":
				t.Fatalf("shared session managed VM lifecycle: %#v", runner.calls)
			}
		}
	}
	if sshCalls != 6 {
		t.Fatalf("SSH calls=%d want install+verify+cleanup for two sessions", sshCalls)
	}
}

func TestSharedSessionRemoteScriptsPreserveHostKeyAndRemoveOnlySession(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	must(t, os.MkdirAll(sshDir, 0o700))
	const hostPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHost host"
	const sessionPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISession session"
	authorizedKeys := filepath.Join(sshDir, "authorized_keys")
	must(t, os.WriteFile(authorizedKeys, []byte(hostPublicKey+"\n"), 0o600))
	keyPath := filepath.Join(home, "id_ed25519")
	knownHostsDir := filepath.Join(home, "Application Support")
	knownHosts := filepath.Join(knownHostsDir, "known_hosts")
	must(t, os.MkdirAll(knownHostsDir, 0o700))
	must(t, os.WriteFile(keyPath, []byte("test"), 0o600))
	must(t, os.WriteFile(knownHosts, []byte("test"), 0o600))
	runner := &fake{}
	runner.hook = func(req core.LocalCommandRequest) (cmdRes, error, bool) {
		if req.Name != "/usr/bin/ssh" {
			return cmdRes{}, nil, false
		}
		cmd := exec.Command("/bin/sh", "-c", req.Args[len(req.Args)-1])
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
		output, err := cmd.CombinedOutput()
		return cmdRes{Stdout: string(output)}, err, true
	}
	b := backendFor(configFor(), runner)
	target := core.SSHTarget{
		User: "lume", Host: "192.0.2.20", Port: "22", Key: keyPath,
		KnownHostsFile: knownHosts, HostKeyAlias: "crabbox-lume-test",
	}
	must(t, b.injectSharedSessionKey(context.Background(), target, sessionPublicKey))
	data, err := os.ReadFile(authorizedKeys)
	must(t, err)
	if string(data) != hostPublicKey+"\n"+sessionPublicKey+"\n" {
		t.Fatalf("authorized_keys after install=%q", data)
	}
	const leaseID = "cbx_remote_cleanup"
	sessionRoot := filepath.Join(home, "crabbox", leaseID)
	must(t, os.MkdirAll(sessionRoot, 0o700))
	must(t, os.WriteFile(filepath.Join(sessionRoot, "artifact"), []byte("test"), 0o600))
	must(t, b.removeSharedSessionRemote(context.Background(), target, filepath.Join(home, "crabbox"), leaseID, sessionPublicKey))
	data, err = os.ReadFile(authorizedKeys)
	must(t, err)
	if string(data) != hostPublicKey+"\n" {
		t.Fatalf("authorized_keys after cleanup=%q", data)
	}
	if _, err := os.Stat(sessionRoot); !os.IsNotExist(err) {
		t.Fatalf("session root remains: %v", err)
	}
	wantKnownHostsArg := "UserKnownHostsFile=" + strconv.Quote(knownHosts)
	for _, call := range runner.calls {
		if call.Name == "/usr/bin/ssh" && !slices.Contains(call.Args, wantKnownHostsArg) {
			t.Fatalf("SSH arguments do not quote known-hosts path with spaces: %#v", call.Args)
		}
	}
}

func TestSharedSessionRejectsUnclaimedVM(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	cfg := configFor()
	cfg.Lume.SharedHost = "unclaimed-vm"
	runner := &fake{responses: results{
		"ls": {Stdout: `[{"name":"unclaimed-vm","os":"macOS","status":"running","ipAddress":"192.0.2.20","locationName":"home"}]`},
	}}
	b := backendFor(cfg, runner)
	_, err := b.Acquire(context.Background(), core.AcquireRequest{Repo: core.Repo{Root: t.TempDir()}})
	want(t, err, "must be a running dedicated Crabbox lease")
	for _, call := range runner.calls {
		if call.Name == "/usr/bin/ssh" {
			t.Fatalf("unclaimed VM reached SSH mutation: %#v", runner.calls)
		}
	}
}
