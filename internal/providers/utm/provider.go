package utm

import (
	"flag"
	"regexp"
	"runtime"
	"strings"

	core "github.com/openclaw/crabbox/internal/cli"
)

func init() {
	core.RegisterProvider(Provider{})
}

type Provider struct{}

var (
	hostOS           = runtime.GOOS
	hostArch         = runtime.GOARCH
	validWindowsUser = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func (Provider) Name() string { return providerName }

func (Provider) Aliases() []string { return []string{"utm-windows", "utm-win11"} }

func (Provider) Spec() core.ProviderSpec {
	return core.ProviderSpec{
		Name:        providerName,
		Family:      "local-vm",
		Kind:        core.ProviderKindSSHLease,
		Targets:     []core.TargetSpec{{OS: core.TargetWindows, WindowsMode: core.WindowsModeNormal}},
		Features:    core.FeatureSet{core.FeatureSSH, core.FeatureCrabboxSync, core.FeatureCleanup},
		Coordinator: core.CoordinatorNever,
	}
}

func (Provider) RegisterFlags(fs *flag.FlagSet, defaults core.Config) any {
	return registerFlags(fs, defaults)
}

func (Provider) ApplyFlags(cfg *core.Config, fs *flag.FlagSet, values any) error {
	return applyFlags(cfg, fs, values)
}

func (Provider) ApplyConfigDefaults(cfg *core.Config) error {
	applyDefaults(cfg)
	return nil
}

func (Provider) ValidateConfig(cfg core.Config) error {
	if cfg.TargetOS != "" && cfg.TargetOS != core.TargetWindows {
		return core.Exit(2, "provider=%s supports target=windows only", providerName)
	}
	if cfg.WindowsMode != "" && cfg.WindowsMode != core.WindowsModeNormal {
		return core.Exit(2, "provider=%s supports windows.mode=normal only", providerName)
	}
	if architectureExplicit(cfg) && cfg.Architecture != architectureARM64 {
		return core.Exit(2, "provider=%s supports architecture=arm64 only", providerName)
	}
	if cfg.UTM.CPUs <= 0 {
		return core.Exit(2, "utm.cpus must be positive")
	}
	if cfg.UTM.MemoryMiB < 4096 {
		return core.Exit(2, "utm.memoryMiB must be at least 4096")
	}
	if cfg.UTM.StartupTimeout <= 0 || cfg.UTM.ShutdownTimeout <= 0 {
		return core.Exit(2, "utm startup and shutdown timeouts must be positive")
	}
	if !validWindowsUser.MatchString(strings.TrimSpace(cfg.UTM.User)) {
		return core.Exit(2, "utm.user must be a local Windows account name containing only letters, digits, dot, underscore, or hyphen")
	}
	return nil
}

func (p Provider) Configure(cfg core.Config, rt core.Runtime) (core.Backend, error) {
	applyDefaults(&cfg)
	if err := p.ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.Tailscale.Enabled || string(cfg.Network) == "tailscale" {
		return nil, core.Exit(2, "--tailscale is not supported for provider=%s", providerName)
	}
	return newBackend(p.Spec(), cfg, rt), nil
}

func (p Provider) ConfigureDoctor(cfg core.Config, rt core.Runtime) (core.DoctorBackend, error) {
	backend, err := p.Configure(cfg, rt)
	if err != nil {
		return nil, err
	}
	doctor, ok := backend.(core.DoctorBackend)
	if !ok {
		return nil, core.Exit(2, "%s doctor backend unavailable", providerName)
	}
	return doctor, nil
}
