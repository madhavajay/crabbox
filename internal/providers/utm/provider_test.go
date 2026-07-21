package utm

import (
	"flag"
	"testing"
	"time"

	core "github.com/openclaw/crabbox/internal/cli"
)

func TestProviderSpec(t *testing.T) {
	spec := (Provider{}).Spec()
	if spec.Name != providerName || spec.Family != "local-vm" || spec.Kind != core.ProviderKindSSHLease || spec.Coordinator != core.CoordinatorNever {
		t.Fatalf("spec=%#v", spec)
	}
	if len(spec.Targets) != 1 || spec.Targets[0].OS != core.TargetWindows || spec.Targets[0].WindowsMode != core.WindowsModeNormal {
		t.Fatalf("targets=%#v", spec.Targets)
	}
	for _, feature := range []core.Feature{core.FeatureSSH, core.FeatureCrabboxSync, core.FeatureCleanup} {
		if !spec.Features.Has(feature) {
			t.Fatalf("missing feature %s", feature)
		}
	}
	if spec.Features.Has(core.FeatureDesktop) {
		t.Fatal("experimental UTM provider must not advertise desktop yet")
	}
}

func TestApplyDefaults(t *testing.T) {
	cfg := core.BaseConfig()
	applyDefaults(&cfg)
	if cfg.Provider != providerName || cfg.TargetOS != core.TargetWindows || cfg.WindowsMode != core.WindowsModeNormal || cfg.SSHUser != "crabbox" || cfg.WorkRoot != `C:\crabbox` || cfg.UTM.CPUs != 6 || cfg.UTM.MemoryMiB != 16384 {
		t.Fatalf("cfg=%#v", cfg)
	}
	if cfg.UTM.StartupTimeout != 10*time.Minute || cfg.UTM.ShutdownTimeout != 2*time.Minute || cfg.UTM.BootstrapKey == "" || cfg.UTM.TemplateManifest == "" {
		t.Fatalf("utm=%#v", cfg.UTM)
	}
}

func TestFlagsApplyUTMConfig(t *testing.T) {
	cfg := core.BaseConfig()
	cfg.Provider = providerName
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	values := registerFlags(fs, cfg)
	args := []string{
		"--utm-cli", "/opt/utmctl", "--utm-template", "base", "--utm-user", "Administrator",
		"--utm-work-root", `D:\work`, "--utm-cpus", "8", "--utm-memory", "12288",
		"--utm-startup-timeout", "12m", "--utm-shutdown-timeout", "90s",
		"--utm-bootstrap-key", "/keys/bootstrap", "--utm-template-manifest", "/images/base.json",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	if err := applyFlags(&cfg, fs, values); err != nil {
		t.Fatal(err)
	}
	if cfg.UTM.CLIPath != "/opt/utmctl" || cfg.UTM.Template != "base" || cfg.UTM.User != "Administrator" || cfg.UTM.WorkRoot != `D:\work` || cfg.UTM.CPUs != 8 || cfg.UTM.MemoryMiB != 12288 || cfg.UTM.StartupTimeout != 12*time.Minute || cfg.UTM.ShutdownTimeout != 90*time.Second || cfg.UTM.BootstrapKey != "/keys/bootstrap" || cfg.UTM.TemplateManifest != "/images/base.json" {
		t.Fatalf("utm=%#v", cfg.UTM)
	}
}

func TestProviderRejectsUnsupportedConfiguration(t *testing.T) {
	provider := Provider{}
	cfg := core.BaseConfig()
	applyDefaults(&cfg)
	cfg.TargetOS = core.TargetLinux
	if err := provider.ValidateConfig(cfg); err == nil {
		t.Fatal("Linux target accepted")
	}
	applyDefaults(&cfg)
	cfg.WindowsMode = core.WindowsModeWSL2
	if _, err := provider.Configure(cfg, core.Runtime{}); err == nil {
		t.Fatal("WSL2 mode accepted")
	}
	cfg.WindowsMode = core.WindowsModeNormal
	cfg.UTM.MemoryMiB = 1024
	if _, err := provider.Configure(cfg, core.Runtime{}); err == nil {
		t.Fatal("undersized memory accepted")
	}
}
