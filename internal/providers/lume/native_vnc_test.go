package lume

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "github.com/openclaw/crabbox/internal/cli"
)

func TestNativeVNCEndpointUsesClaimedLoopbackListener(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	const leaseID = "cbx_native_vnc"
	const name = "crabbox-native-vnc"
	putVM(t, home, name, "bHVtZS1uYXRpdmUtdm5j")
	storageID, err := ensureLumeStorageIdentity(filepath.Join(home, ".lume"))
	must(t, err)
	cfg := configFor()
	immutableID, err := lumeVMImmutableID(cfg, lumeVM{Name: name, LocationName: "home"})
	must(t, err)
	server := core.Server{
		CloudID: name, ImmutableID: immutableID, Provider: providerName, Status: "ready",
		Labels: labels{
			"lease": leaseID, "slug": "native-vnc", "instance": name,
			"storage": "home", "storage_exact": "true", "storage_id": storageID,
			"ssh_user": "lume", "work_root": "/Users/lume/crabbox", "state": "ready",
		},
	}
	must(t, core.ClaimLeaseForRepoProviderScopePondEndpoint(leaseID, "native-vnc", providerName, instanceScope(name), "", t.TempDir(), time.Hour, false, server, core.SSHTarget{}))
	const password = "private-vnc-password"
	runner := &fake{responses: results{
		"get": {Stdout: `[{"name":"crabbox-native-vnc","status":"running","locationName":"home","vncUrl":"vnc://:` + password + `@127.0.0.1:56620"}]`},
	}}
	b := backendFor(cfg, runner)
	endpoint, err := b.NativeVNCEndpoint(bg, core.NativeVNCRequest{Lease: core.LeaseTarget{LeaseID: leaseID, Server: server}})
	must(t, err)
	if endpoint.Host != "127.0.0.1" || endpoint.Port != "56620" || endpoint.Password != password {
		t.Fatalf("endpoint=%#v", endpoint)
	}
}

func TestNativeVNCEndpointRejectsUnsafeOrUntrustedResults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	const leaseID = "cbx_native_vnc_reject"
	const name = "crabbox-native-vnc-reject"
	putVM(t, home, name, "bHVtZS1uYXRpdmUtdm5jLXJlamVjdA==")
	storageID, err := ensureLumeStorageIdentity(filepath.Join(home, ".lume"))
	must(t, err)
	cfg := configFor()
	immutableID, err := lumeVMImmutableID(cfg, lumeVM{Name: name, LocationName: "home"})
	must(t, err)
	server := core.Server{CloudID: name, ImmutableID: immutableID, Provider: providerName, Labels: labels{
		"lease": leaseID, "slug": "reject", "instance": name, "storage": "home",
		"storage_exact": "true", "storage_id": storageID, "state": "ready",
	}}
	must(t, core.ClaimLeaseForRepoProviderScopePondEndpoint(leaseID, "reject", providerName, instanceScope(name), "", t.TempDir(), time.Hour, false, server, core.SSHTarget{}))

	runner := &fake{responses: results{
		"get": {Stdout: `[{"name":"crabbox-native-vnc-reject","status":"running","locationName":"home","vncUrl":"vnc://:private@192.0.2.10:5900"}]`},
	}}
	b := backendFor(cfg, runner)
	_, err = b.NativeVNCEndpoint(bg, core.NativeVNCRequest{Lease: core.LeaseTarget{LeaseID: leaseID, Server: server}})
	want(t, err, "non-loopback")

	const leaked = "must-not-appear-in-error"
	runner.hook = func(req core.LocalCommandRequest) (cmdRes, error, bool) {
		if len(req.Args) > 0 && req.Args[0] == "get" {
			return cmdRes{ExitCode: 1, Stdout: `[{"vncUrl":"vnc://:` + leaked + `@127.0.0.1:5900"}]`}, errors.New("exit status 1"), true
		}
		return cmdRes{}, nil, false
	}
	_, err = b.NativeVNCEndpoint(bg, core.NativeVNCRequest{Lease: core.LeaseTarget{LeaseID: leaseID, Server: server}})
	if err == nil || strings.Contains(err.Error(), leaked) {
		t.Fatalf("credential-bearing error=%v", err)
	}
}
