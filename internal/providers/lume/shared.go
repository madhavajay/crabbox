package lume

import (
	"context"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	core "github.com/openclaw/crabbox/internal/cli"
)

func (b *backend) acquireSharedSession(ctx context.Context, cfg Config, req AcquireRequest) (LeaseTarget, error) {
	unlock, err := lockLumeCapacity(ctx)
	if err != nil {
		return LeaseTarget{}, err
	}
	defer unlock()

	hostIdentifier := strings.TrimSpace(cfg.Lume.SharedHost)
	inst, hostClaim, err := b.resolveInstance(ctx, hostIdentifier)
	if err != nil {
		return LeaseTarget{}, err
	}
	if hostClaim.LeaseID == "" || sharedSessionClaim(hostClaim) {
		return LeaseTarget{}, exit(4, "Lume shared host %q must be a running dedicated Crabbox lease", hostIdentifier)
	}
	hostCfg := configForClaim(cfg, hostClaim)
	if err := requireClaimedStorageIdentity(hostCfg, hostClaim); err != nil {
		return LeaseTarget{}, err
	}
	if !instanceRunning(inst.Status) {
		return LeaseTarget{}, exit(5, "Lume shared host %s is %s; it must be running", inst.Name, blank(normalizedState(inst.Status), "not running"))
	}
	if err := b.verifyClaimedVMIdentity(hostCfg, inst, hostClaim); err != nil {
		return LeaseTarget{}, err
	}
	hostLease, err := b.prepareLease(ctx, hostCfg, inst, hostClaim, false)
	if err != nil {
		return LeaseTarget{}, err
	}

	leaseID := strings.TrimSpace(req.RequestedLeaseID)
	if leaseID == "" {
		leaseID = newLeaseID()
	}
	claims, err := providerClaimList()
	if err != nil {
		return LeaseTarget{}, err
	}
	servers := make([]Server, 0, len(claims))
	for _, claim := range claims {
		servers = append(servers, Server{Labels: claim.Labels})
	}
	slug, err := allocateDirectLeaseSlug(leaseID, req.RequestedSlug, servers)
	if err != nil {
		return LeaseTarget{}, err
	}
	keyPath, publicKey, err := ensureTestboxKeyForConfig(hostCfg, leaseID)
	if err != nil {
		return LeaseTarget{}, err
	}
	cleanupKey := true
	defer func() {
		if cleanupKey {
			removeStoredTestboxKey(leaseID)
		}
	}()
	hostCfg.SSHKey = keyPath

	labels := directLeaseLabels(hostCfg, leaseID, slug, req.Keep, time.Now().UTC())
	labels["instance"] = inst.Name
	copySharedHostLabels(labels, hostClaim.Labels)
	labels["ssh_user"] = hostCfg.Lume.User
	labels["ssh_port"] = sshPort
	labels["work_root"] = hostCfg.Lume.WorkRoot
	labels["state"] = "ready"
	labels[sharedSessionLabel] = "true"
	labels[sharedHostLeaseLabel] = hostClaim.LeaseID
	claim := core.LeaseClaim{
		LeaseID:          leaseID,
		Slug:             slug,
		Provider:         providerName,
		ProviderScope:    sharedSessionScope(inst.Name, leaseID),
		CloudImmutableID: hostClaim.CloudImmutableID,
		Labels:           labels,
	}
	lease, err := b.prepareLease(ctx, hostCfg, inst, claim, false)
	if err != nil {
		return LeaseTarget{}, err
	}
	if req.OnAcquired != nil {
		if err := req.OnAcquired(lease); err != nil {
			return LeaseTarget{}, err
		}
	}

	injected := false
	defer func() {
		if !injected {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = b.removeSharedSessionRemote(cleanupCtx, hostLease.SSH, hostCfg.Lume.WorkRoot, leaseID, publicKey)
	}()
	_, err = core.ClaimLeaseTargetForRepoConfigScopeIfUnchangedDurableAfter(
		leaseID,
		slug,
		hostCfg,
		claim.ProviderScope,
		lease.Server,
		lease.SSH,
		req.Repo.Root,
		hostCfg.IdleTimeout,
		req.Reclaim,
		core.LeaseClaim{},
		false,
		func() error {
			return core.WithLeaseClaimUnchanged(hostClaim.LeaseID, hostClaim, func() error {
				if err := b.injectSharedSessionKey(ctx, hostLease.SSH, publicKey); err != nil {
					return err
				}
				injected = true
				if err := b.runSharedHostSSH(ctx, lease.SSH, "verify Lume shared-session SSH", `uname -s | grep -qx Darwin && test -d "$HOME"`); err != nil {
					return err
				}
				return nil
			})
		},
	)
	if err != nil {
		return LeaseTarget{}, err
	}
	injected = false
	cleanupKey = false
	fmt.Fprintf(b.rt.Stderr, "provisioned shared lease=%s slug=%s instance=%s host_lease=%s work_root=%s\n", leaseID, slug, inst.Name, hostClaim.LeaseID, path.Join(hostCfg.Lume.WorkRoot, leaseID))
	return lease, nil
}

func (b *backend) releaseSharedSession(ctx context.Context, req ReleaseLeaseRequest, claim core.LeaseClaim) error {
	name := instanceNameFromClaim(claim)
	if name == "" {
		return exit(4, "Lume shared lease %s has no host instance", claim.LeaseID)
	}
	hostClaim, err := sharedHostClaim(claim)
	if err != nil {
		return err
	}
	publicKey, err := storedLeasePublicKey(claim.LeaseID)
	if err != nil {
		return err
	}
	claimCfg := configForClaim(b.configForRun(), claim)
	err = core.RemoveLeaseClaimIfUnchangedAfter(claim.LeaseID, claim, func() error {
		live, _, resolveErr := b.resolveClaimedInstance(ctx, hostClaim)
		if resolveErr != nil {
			return resolveErr
		}
		if normalizedState(live.Status) == "missing" {
			return nil
		}
		if !instanceRunning(live.Status) {
			return exit(5, "Lume shared host %s must be running to clean lease %s, found %s", name, claim.LeaseID, blank(normalizedState(live.Status), "unknown"))
		}
		hostCfg := configForClaim(b.configForRun(), hostClaim)
		if err := requireClaimedStorageIdentity(hostCfg, hostClaim); err != nil {
			return err
		}
		if err := b.verifyClaimedVMIdentity(hostCfg, live, hostClaim); err != nil {
			return err
		}
		hostLease, err := b.prepareLease(ctx, hostCfg, live, hostClaim, false)
		if err != nil {
			return err
		}
		if req.GuardedRemoteCleanup != nil {
			cleanupLease, prepareErr := b.prepareLease(ctx, claimCfg, live, claim, false)
			if prepareErr != nil {
				return prepareErr
			}
			req.GuardedRemoteCleanup(ctx, cleanupLease)
		}
		return core.WithLeaseClaimUnchanged(hostClaim.LeaseID, hostClaim, func() error {
			return b.removeSharedSessionRemote(ctx, hostLease.SSH, claimCfg.Lume.WorkRoot, claim.LeaseID, publicKey)
		})
	})
	if err != nil {
		return err
	}
	removeStoredTestboxKey(claim.LeaseID)
	return nil
}

func (b *backend) injectSharedSessionKey(ctx context.Context, target SSHTarget, publicKey string) error {
	publicKey = strings.TrimSpace(publicKey)
	if publicKey == "" || strings.ContainsAny(publicKey, "\r\n") {
		return exit(2, "cannot install an invalid Lume shared-session public key")
	}
	key := shellSingleQuote(publicKey)
	script := `set -eu; umask 077; auth="$HOME/.ssh/authorized_keys"; mkdir -p "$HOME/.ssh"; touch "$auth"; chmod 700 "$HOME/.ssh"; chmod 600 "$auth"; key=` + key + `; grep -qxF "$key" "$auth" || printf '%s\n' "$key" >> "$auth"`
	return b.runSharedHostSSH(ctx, target, "install Lume shared-session SSH key", script)
}

func (b *backend) removeSharedSessionRemote(ctx context.Context, target SSHTarget, workRoot, leaseID, publicKey string) error {
	sessionRoot, err := sharedSessionRoot(workRoot, leaseID)
	if err != nil {
		return err
	}
	publicKey = strings.TrimSpace(publicKey)
	if publicKey == "" || strings.ContainsAny(publicKey, "\r\n") {
		return exit(2, "cannot revoke an invalid Lume shared-session public key")
	}
	key := shellSingleQuote(publicKey)
	root := shellSingleQuote(sessionRoot)
	script := `set -eu; auth="$HOME/.ssh/authorized_keys"; tmp="${auth}.crabbox.$$"; trap 'rm -f "$tmp"' EXIT; key=` + key + `; if [ -f "$auth" ]; then : > "$tmp"; line=; while IFS= read -r line || [ -n "$line" ]; do [ "$line" = "$key" ] || printf '%s\n' "$line" >> "$tmp"; done < "$auth"; chmod 600 "$tmp"; mv "$tmp" "$auth"; fi; rm -rf ` + root
	return b.runSharedHostSSH(ctx, target, "clean Lume shared session", script)
}

func (b *backend) runSharedHostSSH(ctx context.Context, target SSHTarget, action, command string) error {
	if target.User == "" || !validPOSIXUser.MatchString(target.User) || net.ParseIP(strings.TrimSpace(target.Host)) == nil || target.Port != sshPort {
		return exit(5, "%s: invalid Lume SSH target", action)
	}
	if !filepath.IsAbs(target.Key) || !filepath.IsAbs(target.KnownHostsFile) || target.HostKeyAlias == "" || target.ProxyCommand != "" {
		return exit(5, "%s: incomplete authenticated Lume SSH target", action)
	}
	args := []string{
		"-F", "/dev/null",
		"-i", target.Key,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ConnectionAttempts=1",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=2",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + openSSHConfigFileValue(target.KnownHostsFile),
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=" + target.HostKeyAlias,
		"-o", "HostKeyAlgorithms=ssh-ed25519",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"-o", "ControlMaster=no",
		"-o", "LogLevel=ERROR",
		"-p", target.Port,
		"-n",
		target.User + "@" + target.Host,
		command,
	}
	result, err := b.rt.Exec.Run(ctx, LocalCommandRequest{
		Name:                   "/usr/bin/ssh",
		Args:                   args,
		Stdin:                  strings.NewReader(""),
		MaxCapturedOutputBytes: 64 << 10,
	})
	if err != nil {
		return commandError(action, result, err)
	}
	return nil
}

func sharedHostClaim(session core.LeaseClaim) (core.LeaseClaim, error) {
	hostLeaseID := strings.TrimSpace(session.Labels[sharedHostLeaseLabel])
	if hostLeaseID == "" {
		return core.LeaseClaim{}, exit(4, "Lume shared lease %s has no dedicated host lease", session.LeaseID)
	}
	host, ok, exact, err := core.ResolveLeaseClaimForProviderWithExact(hostLeaseID, providerName)
	if err != nil {
		return core.LeaseClaim{}, err
	}
	if !ok || !exact || host.LeaseID != hostLeaseID || sharedSessionClaim(host) {
		return core.LeaseClaim{}, exit(4, "Lume shared lease %s dedicated host claim is missing or changed", session.LeaseID)
	}
	if instanceNameFromClaim(host) != instanceNameFromClaim(session) || strings.TrimSpace(host.CloudImmutableID) == "" || host.CloudImmutableID != session.CloudImmutableID {
		return core.LeaseClaim{}, exit(4, "Lume shared lease %s dedicated host identity changed", session.LeaseID)
	}
	if strings.TrimSpace(host.Labels["storage_id"]) == "" || host.Labels["storage_id"] != session.Labels["storage_id"] {
		return core.LeaseClaim{}, exit(4, "Lume shared lease %s dedicated host storage changed", session.LeaseID)
	}
	return host, nil
}

func sharedSessionsForHost(name, hostLeaseID string) ([]core.LeaseClaim, error) {
	claims, err := providerClaimList()
	if err != nil {
		return nil, err
	}
	out := make([]core.LeaseClaim, 0)
	for _, claim := range claims {
		if !sharedSessionClaim(claim) || instanceNameFromClaim(claim) != name || strings.TrimSpace(claim.Labels[sharedHostLeaseLabel]) != hostLeaseID {
			continue
		}
		out = append(out, claim)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LeaseID < out[j].LeaseID })
	return out, nil
}

func providerClaimList() ([]core.LeaseClaim, error) {
	claims, err := listLeaseClaims()
	if err != nil {
		return nil, err
	}
	out := make([]core.LeaseClaim, 0, len(claims))
	for _, claim := range claims {
		if claim.Provider == providerName && claim.LeaseID != "" {
			out = append(out, claim)
		}
	}
	return out, nil
}

func sortSharedSessionsFirst(claims []core.LeaseClaim) {
	sort.Slice(claims, func(i, j int) bool {
		leftShared := sharedSessionClaim(claims[i])
		rightShared := sharedSessionClaim(claims[j])
		if leftShared != rightShared {
			return leftShared
		}
		return claims[i].LeaseID < claims[j].LeaseID
	})
}

func addLumeResourceLabels(labels map[string]string, cfg Config) {
	if cfg.Lume.CPUs > 0 {
		labels["lume_cpus"] = fmt.Sprintf("%d", cfg.Lume.CPUs)
	}
	if memory := strings.TrimSpace(cfg.Lume.Memory); memory != "" {
		labels["lume_memory"] = memory
	}
}

func copySharedHostLabels(labels, source map[string]string) {
	for _, key := range []string{"base", "storage", "storage_exact", "storage_id", "platform_uuid", "lume_cpus", "lume_memory"} {
		if value := strings.TrimSpace(source[key]); value != "" {
			labels[key] = value
		}
	}
}

func knownHostsLeaseID(labels map[string]string, leaseID string) string {
	if hostLeaseID := strings.TrimSpace(labels[sharedHostLeaseLabel]); hostLeaseID != "" {
		return hostLeaseID
	}
	return leaseID
}

func sharedSessionScope(name, leaseID string) string {
	return instanceScope(name) + "|session:" + strings.TrimSpace(leaseID)
}

func claimScope(claim core.LeaseClaim, name string) string {
	if sharedSessionClaim(claim) {
		return sharedSessionScope(name, claim.LeaseID)
	}
	return instanceScope(name)
}

func sharedSessionClaim(claim core.LeaseClaim) bool {
	return strings.EqualFold(strings.TrimSpace(claim.Labels[sharedSessionLabel]), "true")
}

func sharedSessionRoot(workRoot, leaseID string) (string, error) {
	root := path.Clean(strings.TrimSpace(workRoot))
	sessionRoot := path.Join(root, leaseID)
	if root == "." || root == "/" || !path.IsAbs(root) || path.Dir(sessionRoot) != root || path.Base(sessionRoot) != leaseID {
		return "", exit(2, "refusing unsafe Lume shared-session work root %q", sessionRoot)
	}
	return sessionRoot, nil
}

func storedLeasePublicKey(leaseID string) (string, error) {
	privatePath, err := testboxKeyPath(leaseID)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(privatePath + ".pub")
	if err != nil {
		return "", exit(2, "read Lume shared-session public key for %s: %v", leaseID, err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return "", exit(2, "Lume shared-session public key for %s is invalid", leaseID)
	}
	return key, nil
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func openSSHConfigFileValue(value string) string {
	if strings.ContainsAny(value, " \t\"'") {
		return strconv.Quote(value)
	}
	return value
}
