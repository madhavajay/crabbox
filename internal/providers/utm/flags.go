package utm

import (
	"flag"
	"os"
	"path/filepath"
	"strings"

	core "github.com/openclaw/crabbox/internal/cli"
)

type flagValues struct {
	CLIPath          *string
	Template         *string
	User             *string
	WorkRoot         *string
	CPUs             *int
	MemoryMiB        *int
	StartupTimeout   *string
	ShutdownTimeout  *string
	BootstrapKey     *string
	TemplateManifest *string
}

func registerFlags(fs *flag.FlagSet, defaults core.Config) any {
	return flagValues{
		CLIPath:          fs.String("utm-cli", defaults.UTM.CLIPath, "UTM utmctl path"),
		Template:         fs.String("utm-template", defaults.UTM.Template, "stopped prepared Windows 11 ARM64 UTM template name or UUID"),
		User:             fs.String("utm-user", defaults.UTM.User, "Windows bootstrap and SSH user"),
		WorkRoot:         fs.String("utm-work-root", defaults.UTM.WorkRoot, "Crabbox work root inside Windows leases"),
		CPUs:             fs.Int("utm-cpus", defaults.UTM.CPUs, "virtual CPU count for UTM leases"),
		MemoryMiB:        fs.Int("utm-memory", defaults.UTM.MemoryMiB, "memory in MiB for UTM leases"),
		StartupTimeout:   fs.String("utm-startup-timeout", defaults.UTM.StartupTimeout.String(), "UTM clone startup and SSH timeout"),
		ShutdownTimeout:  fs.String("utm-shutdown-timeout", defaults.UTM.ShutdownTimeout.String(), "UTM graceful shutdown timeout"),
		BootstrapKey:     fs.String("utm-bootstrap-key", defaults.UTM.BootstrapKey, "private key accepted only by the stopped UTM template"),
		TemplateManifest: fs.String("utm-template-manifest", defaults.UTM.TemplateManifest, "owner-only UTM template manifest path"),
	}
}

func applyFlags(cfg *core.Config, fs *flag.FlagSet, values any) error {
	v, ok := values.(flagValues)
	if !ok {
		return nil
	}
	if flagWasSet(fs, "utm-cli") {
		cfg.UTM.CLIPath = core.ExpandUserPath(*v.CLIPath)
	}
	if flagWasSet(fs, "utm-template") {
		cfg.UTM.Template = *v.Template
	}
	if flagWasSet(fs, "utm-user") {
		cfg.UTM.User = *v.User
	}
	if flagWasSet(fs, "utm-work-root") {
		cfg.UTM.WorkRoot = *v.WorkRoot
	}
	if flagWasSet(fs, "utm-cpus") {
		cfg.UTM.CPUs = *v.CPUs
	}
	if flagWasSet(fs, "utm-memory") {
		cfg.UTM.MemoryMiB = *v.MemoryMiB
	}
	if flagWasSet(fs, "utm-startup-timeout") {
		if err := core.ApplyLeaseDuration(&cfg.UTM.StartupTimeout, *v.StartupTimeout); err != nil {
			return err
		}
	}
	if flagWasSet(fs, "utm-shutdown-timeout") {
		if err := core.ApplyLeaseDuration(&cfg.UTM.ShutdownTimeout, *v.ShutdownTimeout); err != nil {
			return err
		}
	}
	if flagWasSet(fs, "utm-bootstrap-key") {
		cfg.UTM.BootstrapKey = core.ExpandUserPath(*v.BootstrapKey)
	}
	if flagWasSet(fs, "utm-template-manifest") {
		cfg.UTM.TemplateManifest = core.ExpandUserPath(*v.TemplateManifest)
	}
	if isUTMProviderName(cfg.Provider) {
		applyDefaults(cfg)
	}
	return nil
}

func applyDefaults(cfg *Config) {
	cfg.Provider = providerName
	if !core.IsTargetExplicit(cfg) {
		cfg.TargetOS = targetWindows
	}
	if mode := explicitWindowsMode(cfg); mode != "" {
		cfg.WindowsMode = mode
	} else if strings.TrimSpace(cfg.WindowsMode) == "" {
		cfg.WindowsMode = windowsModeNormal
	}
	cfg.SSHFallbackPorts = nil
	if strings.TrimSpace(cfg.UTM.CLIPath) == "" {
		cfg.UTM.CLIPath = "utmctl"
	}
	if strings.TrimSpace(cfg.UTM.Template) == "" {
		cfg.UTM.Template = "crabbox-windows-11-arm64"
	}
	if strings.TrimSpace(cfg.UTM.User) == "" {
		cfg.UTM.User = "crabbox"
	}
	if strings.TrimSpace(cfg.UTM.WorkRoot) == "" {
		cfg.UTM.WorkRoot = `C:\crabbox`
	}
	if cfg.UTM.CPUs == 0 {
		cfg.UTM.CPUs = 6
	}
	if cfg.UTM.MemoryMiB == 0 {
		cfg.UTM.MemoryMiB = 16384
	}
	if cfg.UTM.StartupTimeout <= 0 {
		cfg.UTM.StartupTimeout = defaultStartupTimeout
	}
	if cfg.UTM.ShutdownTimeout <= 0 {
		cfg.UTM.ShutdownTimeout = defaultShutdownTimeout
	}
	if strings.TrimSpace(cfg.UTM.BootstrapKey) == "" {
		if dir, err := os.UserConfigDir(); err == nil {
			cfg.UTM.BootstrapKey = filepath.Join(dir, "crabbox", "utm", "template_ed25519")
		}
	}
	if strings.TrimSpace(cfg.UTM.TemplateManifest) == "" {
		if dir, err := os.UserConfigDir(); err == nil {
			cfg.UTM.TemplateManifest = filepath.Join(dir, "crabbox", "utm", "template.json")
		}
	}
	cfg.SSHUser = cfg.UTM.User
	cfg.SSHPort = "22"
	cfg.WorkRoot = cfg.UTM.WorkRoot
	cfg.ServerType = cfg.UTM.Template
}

func isUTMProviderName(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case providerName, "utm-windows", "utm-win11":
		return true
	default:
		return false
	}
}
