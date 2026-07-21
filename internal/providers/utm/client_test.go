package utm

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "github.com/openclaw/crabbox/internal/cli"
)

type runnerFunc func(context.Context, core.LocalCommandRequest) (core.LocalCommandResult, error)

func (f runnerFunc) Run(ctx context.Context, req core.LocalCommandRequest) (core.LocalCommandResult, error) {
	return f(ctx, req)
}

func TestParseUTMList(t *testing.T) {
	output := `UUID                                 Status   Name
11111111-2222-3333-4444-555555555555 started  Windows template with spaces
A1111111-B222-C333-D444-E55555555555 stopped  stopped clone
`
	vms, err := parseUTMList(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(vms) != 2 || vms[0].Status != "running" || vms[0].Name != "Windows template with spaces" || vms[1].Status != "stopped" || vms[1].Name != "stopped clone" {
		t.Fatalf("vms=%#v", vms)
	}
}

func TestParseUTMListRejectsMalformedOutput(t *testing.T) {
	for _, output := range []string{
		"",
		"not a header\n",
		"UUID Status Name\nnot-a-uuid stopped bad\n",
	} {
		if _, err := parseUTMList(output); err == nil {
			t.Fatalf("parseUTMList(%q) succeeded", output)
		}
	}
}

func TestUTMClientCloneReconcilesNewUUID(t *testing.T) {
	const source = "11111111-2222-3333-4444-555555555555"
	const clone = "A1111111-B222-C333-D444-E55555555555"
	calls := 0
	runner := runnerFunc(func(_ context.Context, req core.LocalCommandRequest) (core.LocalCommandResult, error) {
		calls++
		switch calls {
		case 1:
			if strings.Join(req.Args, " ") != "list" {
				t.Fatalf("call 1 args=%v", req.Args)
			}
			return core.LocalCommandResult{Stdout: "UUID Status Name\n" + source + " stopped base\n"}, nil
		case 2:
			if strings.Join(req.Args, " ") != "clone "+source+" --name crabbox-test" {
				t.Fatalf("call 2 args=%v", req.Args)
			}
			return core.LocalCommandResult{}, nil
		case 3:
			return core.LocalCommandResult{Stdout: "UUID Status Name\n" + source + " stopped base\n" + clone + " stopped crabbox-test\n"}, nil
		default:
			t.Fatalf("unexpected call %d: %v", calls, req.Args)
			return core.LocalCommandResult{}, nil
		}
	})
	client := utmClient{cfg: core.BaseConfig(), rt: core.Runtime{Exec: runner}}
	vm, err := client.clone(context.Background(), source, "crabbox-test", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if vm.UUID != clone || vm.Name != "crabbox-test" || calls != 3 {
		t.Fatalf("vm=%#v calls=%d", vm, calls)
	}
}

func TestUTMClientUsesSupportedScriptingSurface(t *testing.T) {
	var observed core.LocalCommandRequest
	runner := runnerFunc(func(_ context.Context, req core.LocalCommandRequest) (core.LocalCommandResult, error) {
		observed = req
		return core.LocalCommandResult{Stdout: `{"id":"11111111-2222-3333-4444-555555555555","name":"clone","status":"stopped","backend":"qemu","configuration":{"architecture":"aarch64","machine":"virt","hypervisor":true,"uefi":true}}`}, nil
	})
	client := utmClient{cfg: core.BaseConfig(), rt: core.Runtime{Exec: runner}}
	vm, err := client.configure(context.Background(), "11111111-2222-3333-4444-555555555555", configureRequest{
		MAC: "02:00:00:00:00:01", SSHPort: 22022, CPUs: 6, MemoryMiB: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	if vm.ID == "" || observed.Name != "/usr/bin/osascript" || len(observed.Args) < 6 || observed.Args[3] != "configure" {
		t.Fatalf("vm=%#v request=%#v", vm, observed)
	}
	payload := observed.Args[len(observed.Args)-1]
	for _, value := range []string{`"sshPort":22022`, `"mac":"02:00:00:00:00:01"`} {
		if !strings.Contains(payload, value) {
			t.Fatalf("payload %q missing %q", payload, value)
		}
	}
	if observed.Stdin == nil || strings.Contains(strings.Join(observed.Args, " "), "config.plist") {
		t.Fatalf("UTM scripting request does not use the supported stdin surface: %#v", observed)
	}
	script, err := io.ReadAll(observed.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"ScriptingBridge", "updateConfigurationWith:", "EmUd", "TcPp", "SmOf", "qemuAdditionalArguments"} {
		if !strings.Contains(string(script), required) {
			t.Fatalf("UTM scripting adapter missing %q", required)
		}
	}
}

func TestUncertainCloneOutcomeRetainsRecoveryIdentity(t *testing.T) {
	cause := exit(5, "clone result unknown")
	err := uncertainCloneOutcome("crabbox-test", cause)
	var uncertain *cloneOutcomeUncertainError
	if !errors.As(err, &uncertain) || uncertain.name != "crabbox-test" || !errors.Is(err, cause) {
		t.Fatalf("uncertain clone error=%#v", err)
	}
}

func TestFindUTMVMRejectsAmbiguousNames(t *testing.T) {
	vms := []utmVM{
		{UUID: "A1111111-B222-C333-D444-E55555555555", Name: "same"},
		{UUID: "B1111111-B222-C333-D444-E55555555555", Name: "same"},
	}
	if _, _, err := findUTMVM(vms, "same"); err == nil {
		t.Fatal("ambiguous name accepted")
	}
}

func TestRequireUTMVersion(t *testing.T) {
	for _, version := range []string{"4.7.4", "4.8.0", "5.0.0"} {
		if err := requireUTMVersion(version); err != nil {
			t.Fatalf("version %s rejected: %v", version, err)
		}
	}
	for _, version := range []string{"", "4.7.3", "3.9.9", "broken"} {
		if err := requireUTMVersion(version); err == nil {
			t.Fatalf("version %q accepted", version)
		}
	}
}

func TestLoadTemplateManifestRequiresOwnerOnlyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "template.json")
	manifest := `{
  "schemaVersion": 1,
  "templateUUID": "11111111-2222-3333-4444-555555555555",
  "templateName": "windows-template",
  "architecture": "arm64",
  "backend": "qemu",
  "machine": "virt",
  "display": "virtio-ramfb",
  "bootstrapHostKeySHA256": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "configurationSHA256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "generalized": false,
  "diagnosticArgumentsRemoved": true,
  "removableMediaRemoved": true
}`
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTemplateManifest(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTemplateManifest(path); err == nil {
		t.Fatal("world-readable manifest accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(manifest+"\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTemplateManifest(path); err == nil {
		t.Fatal("trailing JSON value accepted")
	}
}

func TestValidateTemplateConfiguration(t *testing.T) {
	manifest := templateManifest{
		SchemaVersion: templateManifestSchema, TemplateUUID: "11111111-2222-3333-4444-555555555555", TemplateName: "base",
		Architecture: "arm64", Backend: "qemu", Machine: "virt", Display: "virtio-ramfb", BootstrapHostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		DiagnosticArgumentsRemoved: true, RemovableMediaRemoved: true,
	}
	vm := scriptingVM{
		ID: manifest.TemplateUUID, Name: manifest.TemplateName, Backend: "qemu",
		Configuration: scriptingConfiguration{
			Architecture: "aarch64", Machine: "virt", Hypervisor: true, UEFI: true, DirectoryShareMode: "none",
			Displays:          []scriptingDisplay{{Hardware: "virtio-ramfb"}},
			Drives:            []scriptingDrive{{ID: "disk", Interface: "NVMe"}},
			NetworkInterfaces: []scriptingNetwork{{Hardware: "virtio-net-pci"}},
		},
	}
	fingerprint, err := templateConfigurationSHA256(vm)
	if err != nil {
		t.Fatal(err)
	}
	manifest.ConfigurationSHA256 = fingerprint
	if err := validateTemplateConfiguration(vm, manifest); err != nil {
		t.Fatal(err)
	}
	vm.Configuration.QEMUAdditionalArguments = []scriptingArgument{{ArgumentString: "-qmp"}}
	manifest.ConfigurationSHA256, err = templateConfigurationSHA256(vm)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTemplateConfiguration(vm, manifest); err == nil {
		t.Fatal("diagnostic QMP argument accepted")
	}
}

func TestValidateLeaseConfiguration(t *testing.T) {
	request := configureRequest{MAC: "02:00:00:00:00:01", SSHPort: 22022, CPUs: 6, MemoryMiB: 16384}
	vm := scriptingVM{
		Status: "stopped", Backend: "qemu",
		Configuration: scriptingConfiguration{
			CPUCores: 6, Memory: 16384, DirectoryShareMode: "none",
			NetworkInterfaces: []scriptingNetwork{{
				Address: "02:00:00:00:00:01", Hardware: "virtio-net-pci", Mode: "emulated",
				PortForwards: []scriptingPortForward{{Protocol: "TCP", HostAddress: sshHost, HostPort: 22022, GuestPort: 22}},
			}},
		},
	}
	if err := validateLeaseConfiguration(vm, request); err != nil {
		t.Fatal(err)
	}
	vm.Configuration.NetworkInterfaces[0].PortForwards[0].HostAddress = "0.0.0.0"
	if err := validateLeaseConfiguration(vm, request); err == nil {
		t.Fatal("non-loopback SSH forward accepted")
	}
}

func TestCommandErrorIncludesBoundedProviderOutput(t *testing.T) {
	err := commandError("utmctl list", core.LocalCommandResult{ExitCode: 5, Stderr: "denied"}, errors.New("exit status 5"))
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err=%v", err)
	}
}
