package utm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const maxBootstrapOutputBytes = 2 << 20

func (b *backend) bootstrapGuest(ctx context.Context, cfg Config, port int, manifest templateManifest, leaseKeyPath, leasePublicKey, leaseID, vmID string) (SSHTarget, error) {
	bootstrapClient, err := dialWindowsSSH(ctx, sshHost, port, cfg.UTM.User, cfg.UTM.BootstrapKey, manifest.BootstrapHostKeySHA256)
	if err != nil {
		return SSHTarget{}, exit(5, "connect to UTM template bootstrap SSH: %v", err)
	}
	bootstrapScript := windowsBootstrapPowerShell(cfg, leasePublicKey)
	output, runErr := runPowerShell(ctx, bootstrapClient, bootstrapScript)
	_ = bootstrapClient.Close()
	if runErr != nil {
		// The shared Windows bootstrap restarts sshd after publishing the ready
		// marker. That can terminate the bootstrap channel before an exit status
		// arrives, so prove the new key and marker instead of treating EOF alone
		// as a provisioning failure.
		fmt.Fprintf(b.rt.Stderr, "warning: UTM Windows bootstrap channel closed: %v detail=%s\n", runErr, boundedDetail(output))
	}

	leaseClient, err := waitForLeaseSSH(ctx, sshHost, port, cfg.UTM.User, leaseKeyPath, manifest.BootstrapHostKeySHA256, cfg.UTM.StartupTimeout)
	if err != nil {
		return SSHTarget{}, exit(5, "verify per-lease UTM SSH key: %v", err)
	}
	rotationScript := `$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath 'C:\ProgramData\crabbox\setup-complete')) { throw 'Crabbox Windows bootstrap marker is missing' }
$root = Join-Path $env:ProgramData 'ssh'
$sshKeygen = @((Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'), 'C:\Program Files\OpenSSH\ssh-keygen.exe') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $sshKeygen) { throw 'ssh-keygen.exe not found' }
$stagedKey = Join-Path $root ('crabbox_host_ed25519_' + [Guid]::NewGuid().ToString('N'))
$stagedPublicKey = $stagedKey + '.pub'
try {
  $keygenProcess = Start-Process -FilePath $sshKeygen -ArgumentList ('-q -t ed25519 -N "" -f "' + $stagedKey + '"') -Wait -PassThru -NoNewWindow
  if ($keygenProcess.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $stagedKey) -or -not (Test-Path -LiteralPath $stagedPublicKey)) {
    throw "ssh-keygen failed with exit code $($keygenProcess.ExitCode)"
  }
  $currentUserSID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  & icacls.exe $stagedKey /inheritance:r /remove:g "*$currentUserSID" /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'failed to restrict staged SSH host key ACL' }
  & icacls.exe $stagedKey /setowner '*S-1-5-18' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'failed to set staged SSH host key owner' }
  $publicKey = (Get-Content -Raw -LiteralPath $stagedPublicKey).Trim()
  Move-Item -Force -LiteralPath $stagedKey -Destination (Join-Path $root 'ssh_host_ed25519_key')
  Move-Item -Force -LiteralPath $stagedPublicKey -Destination (Join-Path $root 'ssh_host_ed25519_key.pub')
  Write-Output $publicKey
} finally {
  Remove-Item -Force -LiteralPath $stagedKey, $stagedPublicKey -ErrorAction SilentlyContinue
}
`
	rotationOutput, rotateErr := runPowerShell(ctx, leaseClient, rotationScript)
	if rotateErr != nil {
		_ = leaseClient.Close()
		return SSHTarget{}, exit(5, "rotate UTM SSH host keys: %v: %s", rotateErr, boundedDetail(rotationOutput))
	}
	publicKeyData, err := readRemoteFile(leaseClient, "C:/ProgramData/ssh/ssh_host_ed25519_key.pub", 64<<10)
	if err != nil {
		_ = leaseClient.Close()
		return SSHTarget{}, exit(5, "read rotated UTM SSH host key: %v", err)
	}
	newPublicKey, newFingerprint, err := parseWindowsHostPublicKey(string(publicKeyData))
	if err != nil {
		_ = leaseClient.Close()
		return SSHTarget{}, err
	}
	restartScript := `Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 2; Restart-Service -Name sshd -Force')`
	restartOutput, restartErr := runPowerShell(ctx, leaseClient, restartScript)
	_ = leaseClient.Close()
	if restartErr != nil {
		return SSHTarget{}, exit(5, "restart UTM guest SSH after host-key rotation: %v: %s", restartErr, boundedDetail(restartOutput))
	}

	if err := waitForHostKey(ctx, sshHost, port, cfg.UTM.User, leaseKeyPath, newFingerprint, 90*time.Second); err != nil {
		return SSHTarget{}, err
	}
	target := sshTargetFromConfig(cfg, sshHost)
	target.Key = leaseKeyPath
	target.Port = strconv.Itoa(port)
	target.FallbackPorts = nil
	target.ReadyCheck = nativeWindowsReadyCheck()
	target.HostKeyAlias = "crabbox-utm-" + strings.ToLower(vmID)
	if err := useLeaseKnownHosts(&target, leaseID); err != nil {
		return SSHTarget{}, err
	}
	if err := writeKnownHost(target.KnownHostsFile, target.HostKeyAlias, newPublicKey); err != nil {
		return SSHTarget{}, err
	}
	return target, nil
}

func dialWindowsSSH(ctx context.Context, host string, port int, user, privateKeyPath, expectedFingerprint string) (*ssh.Client, error) {
	privateKey, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	expectedFingerprint = strings.TrimSpace(expectedFingerprint)
	config := &ssh.ClientConfig{
		User:              strings.TrimSpace(user),
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			actual := ssh.FingerprintSHA256(key)
			if actual != expectedFingerprint {
				return fmt.Errorf("host key mismatch: expected %s, found %s", expectedFingerprint, actual)
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, address, config)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	return ssh.NewClient(clientConnection, channels, requests), nil
}

// runPowerShell stages a complete script through SFTP before execution.
// Windows OpenSSH can let a short powershell -Command - process exit before
// x/crypto/ssh starts copying channel stdin, silently dropping multiline input.
func runPowerShell(ctx context.Context, client *ssh.Client, script string) (string, error) {
	remotePath, err := randomRemotePowerShellPath()
	if err != nil {
		return "", err
	}
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return "", fmt.Errorf("start guest SFTP client: %w", err)
	}
	remoteFile, err := sftpClient.Create(remotePath)
	if err != nil {
		_ = sftpClient.Close()
		return "", fmt.Errorf("create guest PowerShell script: %w", err)
	}
	// Windows PowerShell 5.1 reliably recognizes UTF-8 when a BOM is present.
	// Delete the script before running its body so an sshd restart cannot leave
	// reusable bootstrap material behind.
	contents := append([]byte{0xef, 0xbb, 0xbf}, []byte("Remove-Item -Force -LiteralPath $PSCommandPath -ErrorAction SilentlyContinue\r\n"+script)...)
	if _, err := remoteFile.Write(contents); err != nil {
		_ = remoteFile.Close()
		_ = sftpClient.Remove(remotePath)
		_ = sftpClient.Close()
		return "", fmt.Errorf("write guest PowerShell script: %w", err)
	}
	if err := remoteFile.Close(); err != nil {
		_ = sftpClient.Remove(remotePath)
		_ = sftpClient.Close()
		return "", fmt.Errorf("close guest PowerShell script: %w", err)
	}
	_ = sftpClient.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var output cappedBuffer
	session.Stdout = &output
	session.Stderr = &output
	windowsPath := strings.ReplaceAll(remotePath, "/", `\`)
	command := `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "` + windowsPath + `"`
	done := make(chan error, 1)
	go func() {
		done <- session.Run(command)
	}()
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return output.String(), context.Cause(ctx)
	case err := <-done:
		if output.overflow {
			return output.String(), errors.New("guest bootstrap output exceeded limit")
		}
		return output.String(), err
	}
}

func randomRemotePowerShellPath() (string, error) {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate guest PowerShell script name: %w", err)
	}
	return "C:/Windows/Temp/crabbox-" + hex.EncodeToString(suffix[:]) + ".ps1", nil
}

func readRemoteFile(client *ssh.Client, path string, limit int64) ([]byte, error) {
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return nil, fmt.Errorf("start guest SFTP client: %w", err)
	}
	defer sftpClient.Close()
	file, err := sftpClient.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("guest file exceeds %d bytes", limit)
	}
	return data, nil
}

type cappedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *cappedBuffer) Write(data []byte) (int, error) {
	original := len(data)
	remaining := maxBootstrapOutputBytes - b.Len()
	if remaining > 0 {
		if len(data) > remaining {
			data = data[:remaining]
			b.overflow = true
		}
		_, _ = b.Buffer.Write(data)
	} else if original > 0 {
		b.overflow = true
	}
	return original, nil
}

func parseWindowsHostPublicKey(output string) (string, string, error) {
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ssh-ed25519 ") {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return "", "", exit(5, "parse rotated UTM SSH host key: %v", err)
		}
		return line, ssh.FingerprintSHA256(key), nil
	}
	return "", "", exit(5, "rotated UTM SSH host key was not returned by the guest: %q", boundedDetail(output))
}

func waitForLeaseSSH(ctx context.Context, host string, port int, user, keyPath, fingerprint string, timeout time.Duration) (*ssh.Client, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		client, err := dialWindowsSSH(ctx, host, port, user, keyPath, fingerprint)
		if err == nil {
			return client, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		if err := sleepContext(ctx, time.Second); err != nil {
			return nil, err
		}
	}
}

func waitForHostKey(ctx context.Context, host string, port int, user, keyPath, fingerprint string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		client, err := dialWindowsSSH(ctx, host, port, user, keyPath, fingerprint)
		if err == nil {
			_ = client.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return exit(5, "timed out waiting for rotated UTM SSH host key: %v", lastErr)
		}
		if err := sleepContext(ctx, time.Second); err != nil {
			return err
		}
	}
}

func writeKnownHost(path, alias, publicKey string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return exit(2, "prepare UTM known-hosts directory: %v", err)
	}
	line := strings.TrimSpace(alias) + " " + strings.TrimSpace(publicKey) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		return exit(2, "write UTM known-hosts file: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return exit(2, "restrict UTM known-hosts file: %v", err)
	}
	return nil
}

func boundedDetail(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 4096 {
		value = value[len(value)-4096:]
	}
	return value
}
