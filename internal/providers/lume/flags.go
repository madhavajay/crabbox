package lume

import (
	"flag"
	"path"
	"regexp"
	"strings"

	core "github.com/openclaw/crabbox/internal/cli"
)

var validLumeMemory = regexp.MustCompile(`(?i)^[1-9][0-9]*(?:[kmgt]b)?$`)

type flagValues struct {
	CLIPath    *string
	Base       *string
	Storage    *string
	User       *string
	WorkRoot   *string
	SharedHost *string
	CPUs       *int
	Memory     *string
}

func registerFlags(fs *flag.FlagSet, defaults core.Config) any {
	return flagValues{
		CLIPath:    fs.String("lume-cli", defaults.Lume.CLIPath, "path to the Lume CLI"),
		Base:       fs.String("lume-base", defaults.Lume.Base, "stopped Lume VM to clone for each lease"),
		Storage:    fs.String("lume-storage", defaults.Lume.Storage, "optional Lume storage location"),
		User:       fs.String("lume-user", defaults.Lume.User, "guest account prepared for SSH"),
		WorkRoot:   fs.String("lume-work-root", defaults.Lume.WorkRoot, "guest work root"),
		SharedHost: fs.String("lume-shared-host", defaults.Lume.SharedHost, "existing running dedicated Lume lease or slug to share across logical leases"),
		CPUs:       fs.Int("lume-cpus", defaults.Lume.CPUs, "CPU count for cloned Lume VMs; 0 inherits the base"),
		Memory:     fs.String("lume-memory", defaults.Lume.Memory, "memory for cloned Lume VMs (for example 16GB); empty inherits the base"),
	}
}

func applyFlags(cfg *core.Config, fs *flag.FlagSet, values any) error {
	v, ok := values.(flagValues)
	if !ok {
		return nil
	}
	if flagWasSet(fs, "lume-cli") {
		cfg.Lume.CLIPath = *v.CLIPath
	}
	if flagWasSet(fs, "lume-base") {
		cfg.Lume.Base = *v.Base
	}
	if flagWasSet(fs, "lume-storage") {
		cfg.Lume.Storage = *v.Storage
	}
	if flagWasSet(fs, "lume-user") {
		cfg.Lume.User = *v.User
	}
	if flagWasSet(fs, "lume-work-root") {
		cfg.Lume.WorkRoot = *v.WorkRoot
	}
	if flagWasSet(fs, "lume-shared-host") {
		cfg.Lume.SharedHost = strings.TrimSpace(*v.SharedHost)
	}
	if flagWasSet(fs, "lume-cpus") {
		cfg.Lume.CPUs = *v.CPUs
	}
	if flagWasSet(fs, "lume-memory") {
		cfg.Lume.Memory = strings.TrimSpace(*v.Memory)
	}
	if isLumeProviderName(cfg.Provider) {
		applyDefaults(cfg)
		return validateConfig(cfg)
	}
	return nil
}

func validateConfig(cfg *core.Config) error {
	if strings.TrimSpace(cfg.Lume.CLIPath) == "" {
		return exit(2, "lume CLI path must not be empty")
	}
	if strings.TrimSpace(cfg.Lume.Base) == "" {
		return exit(2, "lume base VM must not be empty")
	}
	if strings.TrimSpace(cfg.Lume.Storage) == "ephemeral" {
		return exit(2, "lume storage \"ephemeral\" is not supported because Lume excludes ephemeral VMs from inventory")
	}
	if cfg.Lume.CPUs < 0 {
		return exit(2, "lume CPU count must be non-negative (got %d)", cfg.Lume.CPUs)
	}
	cfg.Lume.Memory = strings.TrimSpace(cfg.Lume.Memory)
	if cfg.Lume.Memory != "" && !validLumeMemory.MatchString(cfg.Lume.Memory) {
		return exit(2, "lume memory must be a positive size such as 16GB")
	}
	if !validPOSIXUser.MatchString(cfg.Lume.User) {
		return exit(2, "lume user %q is not a valid POSIX account name", cfg.Lume.User)
	}
	cfg.Lume.WorkRoot = path.Clean(strings.TrimSpace(cfg.Lume.WorkRoot))
	cfg.WorkRoot = cfg.Lume.WorkRoot
	userHome := "/Users/" + cfg.Lume.User
	if !path.IsAbs(cfg.Lume.WorkRoot) || !strings.HasPrefix(cfg.Lume.WorkRoot, userHome+"/") {
		return exit(2, "lume work root must be beneath /Users/%s", cfg.Lume.User)
	}
	return nil
}

func isLumeProviderName(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case providerName, "local-lume", "lume-macos":
		return true
	default:
		return false
	}
}
