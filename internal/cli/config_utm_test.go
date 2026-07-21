package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestApplyFileUTMConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := `utm:
  cliPath: /Applications/UTM.app/Contents/MacOS/utmctl
  template: windows-arm-base
  user: Administrator
  workRoot: D:\crabbox
  cpus: 8
  memoryMiB: 12288
  startupTimeout: 12m
  shutdownTimeout: 90s
  bootstrapKey: ~/.config/crabbox/utm/bootstrap
  templateManifest: ~/.config/crabbox/utm/template.json
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := readFileConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig()
	if err := applyFileConfig(&cfg, file); err != nil {
		t.Fatal(err)
	}
	if cfg.UTM.CLIPath != "/Applications/UTM.app/Contents/MacOS/utmctl" || cfg.UTM.Template != "windows-arm-base" || cfg.UTM.User != "Administrator" || cfg.UTM.WorkRoot != `D:\crabbox` || cfg.UTM.CPUs != 8 || cfg.UTM.MemoryMiB != 12288 || cfg.UTM.StartupTimeout != 12*time.Minute || cfg.UTM.ShutdownTimeout != 90*time.Second {
		t.Fatalf("utm=%#v", cfg.UTM)
	}
	if cfg.UTM.BootstrapKey == "" || cfg.UTM.TemplateManifest == "" {
		t.Fatalf("UTM paths not expanded: %#v", cfg.UTM)
	}
}

func TestRepositoryConfigCannotSetUTMHostControl(t *testing.T) {
	cfg := baseConfig()
	before := cfg.UTM
	file := fileConfig{UTM: &fileUTMConfig{
		CLIPath: "/tmp/attacker", Template: "attacker", User: "attacker", WorkRoot: `C:\attacker`,
		CPUs: 99, MemoryMiB: 99999, BootstrapKey: "/tmp/key", TemplateManifest: "/tmp/manifest",
	}}
	if err := applyFileConfigWithTrust(&cfg, file, false); err != nil {
		t.Fatal(err)
	}
	if cfg.UTM != before {
		t.Fatalf("repository config changed UTM host control: before=%#v after=%#v", before, cfg.UTM)
	}
}

func TestUTMEnvironmentConfig(t *testing.T) {
	t.Setenv("CRABBOX_UTM_CLI", "/opt/utmctl")
	t.Setenv("CRABBOX_UTM_TEMPLATE", "env-template")
	t.Setenv("CRABBOX_UTM_USER", "EnvUser")
	t.Setenv("CRABBOX_UTM_WORK_ROOT", `E:\work`)
	t.Setenv("CRABBOX_UTM_CPUS", "10")
	t.Setenv("CRABBOX_UTM_MEMORY", "20480")
	t.Setenv("CRABBOX_UTM_STARTUP_TIMEOUT", "14m")
	t.Setenv("CRABBOX_UTM_SHUTDOWN_TIMEOUT", "75s")
	t.Setenv("CRABBOX_UTM_BOOTSTRAP_KEY", "/keys/env")
	t.Setenv("CRABBOX_UTM_TEMPLATE_MANIFEST", "/manifests/env.json")
	cfg := baseConfig()
	if err := applyEnv(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.UTM.CLIPath != "/opt/utmctl" || cfg.UTM.Template != "env-template" || cfg.UTM.User != "EnvUser" || cfg.UTM.WorkRoot != `E:\work` || cfg.UTM.CPUs != 10 || cfg.UTM.MemoryMiB != 20480 || cfg.UTM.StartupTimeout != 14*time.Minute || cfg.UTM.ShutdownTimeout != 75*time.Second || cfg.UTM.BootstrapKey != "/keys/env" || cfg.UTM.TemplateManifest != "/manifests/env.json" {
		t.Fatalf("utm=%#v", cfg.UTM)
	}
}
