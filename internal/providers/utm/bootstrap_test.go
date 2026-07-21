package utm

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseWindowsHostPublicKey(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " test-host"
	parsed, fingerprint, err := parseWindowsHostPublicKey("diagnostic\r\n" + line + "\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if parsed != line || fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatalf("parsed=%q fingerprint=%q", parsed, fingerprint)
	}
	if _, _, err := parseWindowsHostPublicKey("ssh-rsa invalid"); err == nil {
		t.Fatal("missing Ed25519 key accepted")
	}
}

func TestValidateBootstrapKeyMatchesPublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bootstrap")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(publicKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapKey(path); err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ssh.NewPublicKey(otherPublic)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(otherKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapKey(path); err == nil {
		t.Fatal("mismatched bootstrap key pair accepted")
	}
}

func TestRandomRemotePowerShellPath(t *testing.T) {
	first, err := randomRemotePowerShellPath()
	if err != nil {
		t.Fatal(err)
	}
	second, err := randomRemotePowerShellPath()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{first, second} {
		if !strings.HasPrefix(path, "C:/Windows/Temp/crabbox-") || !strings.HasSuffix(path, ".ps1") || strings.ContainsAny(path, " '\";`$") {
			t.Fatalf("unsafe remote script path %q", path)
		}
	}
	if first == second {
		t.Fatalf("remote script paths collided: %q", first)
	}
}

func TestWriteKnownHostRestrictsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeKnownHost(path, "crabbox-utm-test", "ssh-ed25519 AAAA test"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("known-hosts mode=%#o", info.Mode().Perm())
	}
}

func TestCappedBufferBoundsBootstrapOutput(t *testing.T) {
	var buffer cappedBuffer
	input := make([]byte, maxBootstrapOutputBytes+1)
	n, err := buffer.Write(input)
	if err != nil || n != len(input) {
		t.Fatalf("write=(%d, %v)", n, err)
	}
	if !buffer.overflow || buffer.Len() != maxBootstrapOutputBytes {
		t.Fatalf("overflow=%v len=%d", buffer.overflow, buffer.Len())
	}
}
