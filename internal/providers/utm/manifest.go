package utm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

const templateManifestSchema = 1

var (
	validUUID                = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	validSHA256Fingerprint   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	validConfigurationSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type templateManifest struct {
	SchemaVersion              int      `json:"schemaVersion"`
	TemplateUUID               string   `json:"templateUUID"`
	TemplateName               string   `json:"templateName"`
	Architecture               string   `json:"architecture"`
	Backend                    string   `json:"backend"`
	Machine                    string   `json:"machine"`
	Display                    string   `json:"display"`
	BootstrapHostKeySHA256     string   `json:"bootstrapHostKeySHA256"`
	ConfigurationSHA256        string   `json:"configurationSHA256"`
	Generalized                bool     `json:"generalized"`
	DiagnosticArgumentsRemoved bool     `json:"diagnosticArgumentsRemoved"`
	RemovableMediaRemoved      bool     `json:"removableMediaRemoved"`
	RequiredDrivers            []string `json:"requiredDrivers,omitempty"`
	ForbiddenDrivers           []string `json:"forbiddenDrivers,omitempty"`
}

func loadTemplateManifest(path string) (templateManifest, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return templateManifest{}, exit(2, "provider=%s requires --utm-template-manifest", providerName)
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return templateManifest{}, exit(2, "UTM template manifest not found: %s", path)
		}
		return templateManifest{}, exit(2, "inspect UTM template manifest %s: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return templateManifest{}, exit(2, "UTM template manifest must be a regular file: %s", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return templateManifest{}, exit(2, "UTM template manifest permissions must not allow group or other access: %s mode=%#o", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return templateManifest{}, exit(2, "read UTM template manifest %s: %v", path, err)
	}
	var manifest templateManifest
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return templateManifest{}, exit(2, "parse UTM template manifest %s: %v", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return templateManifest{}, exit(2, "parse UTM template manifest %s: %v", path, err)
	}
	if err := validateTemplateManifest(manifest); err != nil {
		return templateManifest{}, exit(2, "invalid UTM template manifest %s: %v", path, err)
	}
	return manifest, nil
}

func validateTemplateManifest(manifest templateManifest) error {
	if manifest.SchemaVersion != templateManifestSchema {
		return fmt.Errorf("schemaVersion=%d, want %d", manifest.SchemaVersion, templateManifestSchema)
	}
	if !validUUID.MatchString(strings.TrimSpace(manifest.TemplateUUID)) {
		return errors.New("templateUUID is missing or invalid")
	}
	if strings.TrimSpace(manifest.TemplateName) == "" {
		return errors.New("templateName is required")
	}
	if !strings.EqualFold(strings.TrimSpace(manifest.Architecture), "aarch64") && !strings.EqualFold(strings.TrimSpace(manifest.Architecture), "arm64") {
		return fmt.Errorf("architecture=%q is not ARM64", manifest.Architecture)
	}
	if !strings.EqualFold(strings.TrimSpace(manifest.Backend), "qemu") {
		return fmt.Errorf("backend=%q, want qemu", manifest.Backend)
	}
	if !strings.EqualFold(strings.TrimSpace(manifest.Machine), "virt") {
		return fmt.Errorf("machine=%q, want virt", manifest.Machine)
	}
	if !strings.EqualFold(strings.TrimSpace(manifest.Display), "virtio-ramfb") {
		return fmt.Errorf("display=%q, want virtio-ramfb", manifest.Display)
	}
	if !validSHA256Fingerprint.MatchString(strings.TrimSpace(manifest.BootstrapHostKeySHA256)) {
		return errors.New("bootstrapHostKeySHA256 must be an OpenSSH SHA-256 fingerprint")
	}
	if !validConfigurationSHA256.MatchString(strings.TrimSpace(manifest.ConfigurationSHA256)) {
		return errors.New("configurationSHA256 must be a lowercase SHA-256 digest")
	}
	if !manifest.DiagnosticArgumentsRemoved {
		return errors.New("diagnostic QMP arguments must be removed")
	}
	if !manifest.RemovableMediaRemoved {
		return errors.New("removable installer media must be removed")
	}
	return nil
}

func validateBootstrapKey(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return exit(2, "provider=%s requires --utm-bootstrap-key", providerName)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return exit(2, "inspect UTM bootstrap key %s: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return exit(2, "UTM bootstrap key must be a regular file: %s", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return exit(2, "UTM bootstrap key permissions must be 0600 or stricter: %s mode=%#o", path, info.Mode().Perm())
	}
	pubInfo, err := os.Stat(path + ".pub")
	if err != nil || !pubInfo.Mode().IsRegular() {
		return exit(2, "UTM bootstrap public key is missing: %s.pub", path)
	}
	privateData, err := os.ReadFile(path)
	if err != nil {
		return exit(2, "read UTM bootstrap key %s: %v", path, err)
	}
	signer, err := ssh.ParsePrivateKey(privateData)
	if err != nil {
		return exit(2, "parse UTM bootstrap key %s: %v", path, err)
	}
	publicData, err := os.ReadFile(path + ".pub")
	if err != nil {
		return exit(2, "read UTM bootstrap public key %s.pub: %v", path, err)
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicData)
	if err != nil {
		return exit(2, "parse UTM bootstrap public key %s.pub: %v", path, err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), publicKey.Marshal()) {
		return exit(2, "UTM bootstrap private and public keys do not match: %s", path)
	}
	return nil
}
