package utm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	defaultStartupTimeout  = 10 * time.Minute
	defaultShutdownTimeout = 2 * time.Minute
)

type backend struct {
	spec ProviderSpec
	cfg  Config
	rt   Runtime
}

func newBackend(spec ProviderSpec, cfg Config, rt Runtime) Backend {
	applyDefaults(&cfg)
	return &backend{spec: spec, cfg: cfg, rt: rt}
}

func (b *backend) Spec() ProviderSpec { return b.spec }

func (b *backend) configForRun() Config {
	cfg := b.cfg
	applyDefaults(&cfg)
	return cfg
}

func (b *backend) client(cfg Config) utmClient {
	return utmClient{cfg: cfg, rt: b.rt}
}

func (b *backend) SupportsRequestedLeaseID() bool { return true }

func (b *backend) RebindResolvedLeaseTarget(target *LeaseTarget, leaseID string) error {
	useStoredTestboxKey(&target.SSH, leaseID)
	if err := useLeaseKnownHosts(&target.SSH, leaseID); err != nil {
		return err
	}
	return nil
}

func (b *backend) Doctor(ctx context.Context, req DoctorRequest) (DoctorResult, error) {
	cfg := b.configForRun()
	if err := requireHost(); err != nil {
		return DoctorResult{}, err
	}
	manifest, err := loadTemplateManifest(cfg.UTM.TemplateManifest)
	if err != nil {
		return DoctorResult{}, err
	}
	if err := validateBootstrapKey(cfg.UTM.BootstrapKey); err != nil {
		return DoctorResult{}, err
	}
	client := b.client(cfg)
	version, err := client.version(ctx)
	if err != nil {
		return DoctorResult{}, err
	}
	if err := requireUTMVersion(version); err != nil {
		return DoctorResult{}, err
	}
	vms, err := client.list(ctx)
	if err != nil {
		return DoctorResult{}, err
	}
	template, err := resolveTemplate(vms, cfg.UTM.Template, manifest)
	if err != nil {
		return DoctorResult{}, err
	}
	if template.Status != "stopped" {
		return DoctorResult{}, exit(2, "UTM template %q must be stopped, found %s", template.Name, template.Status)
	}
	inspected, err := client.inspect(ctx, template.UUID)
	if err != nil {
		return DoctorResult{}, err
	}
	if err := validateTemplateConfiguration(inspected, manifest); err != nil {
		return DoctorResult{}, err
	}
	claims, err := providerClaims()
	if err != nil {
		return DoctorResult{}, err
	}
	probe := "unchecked"
	if req.ProbeSSH {
		probe = "requires_running_lease"
	}
	message := fmt.Sprintf("cli=ready control_plane=local inventory=ready mutation=false version=%s leases=%d template=%s template_uuid=%s template_state=stopped architecture=arm64 backend=qemu display=virtio-ramfb generalized=%t ssh_probe=%s", version, len(claims), template.Name, template.UUID, manifest.Generalized, probe)
	checks := []DoctorCheck{}
	if !manifest.Generalized {
		checks = append(checks, DoctorCheck{Status: "warning", Check: "template_generalized", Message: "template manifest reports generalized=false; use only for disposable workgroup testing", Details: map[string]string{"mutation": "false"}})
	}
	return DoctorResult{Provider: providerName, Message: message, Checks: checks}, nil
}

func (b *backend) Acquire(ctx context.Context, req AcquireRequest) (LeaseTarget, error) {
	cfg := b.configForRun()
	if err := requireHost(); err != nil {
		return LeaseTarget{}, err
	}
	if strings.TrimSpace(req.Repo.Root) == "" {
		return LeaseTarget{}, exit(2, "provider=%s requires a repository root so ownership is persisted before cloning", providerName)
	}
	manifest, err := loadTemplateManifest(cfg.UTM.TemplateManifest)
	if err != nil {
		return LeaseTarget{}, err
	}
	if err := validateBootstrapKey(cfg.UTM.BootstrapKey); err != nil {
		return LeaseTarget{}, err
	}
	client := b.client(cfg)
	vms, err := client.list(ctx)
	if err != nil {
		return LeaseTarget{}, err
	}
	template, err := resolveTemplate(vms, cfg.UTM.Template, manifest)
	if err != nil {
		return LeaseTarget{}, err
	}
	if template.Status != "stopped" {
		return LeaseTarget{}, exit(2, "UTM template %q must be stopped, found %s", template.Name, template.Status)
	}
	inspected, err := client.inspect(ctx, template.UUID)
	if err != nil {
		return LeaseTarget{}, err
	}
	if err := validateTemplateConfiguration(inspected, manifest); err != nil {
		return LeaseTarget{}, err
	}

	leaseID := strings.TrimSpace(req.RequestedLeaseID)
	if leaseID == "" {
		leaseID = newLeaseID()
	}
	servers, err := serversForSlugAllocation(vms)
	if err != nil {
		return LeaseTarget{}, err
	}
	slug, err := allocateDirectLeaseSlug(leaseID, req.RequestedSlug, servers)
	if err != nil {
		return LeaseTarget{}, err
	}
	keyPath, publicKey, err := ensureTestboxKeyForConfig(cfg, leaseID)
	if err != nil {
		return LeaseTarget{}, err
	}
	keepKey := false
	defer func() {
		if !keepKey {
			removeStoredTestboxKey(leaseID)
		}
	}()
	name := leaseProviderName(leaseID, slug)
	port, err := reserveLoopbackPort()
	if err != nil {
		return LeaseTarget{}, err
	}
	mac, err := randomMAC()
	if err != nil {
		return LeaseTarget{}, err
	}
	labels := directLeaseLabels(cfg, leaseID, slug, req.Keep, time.Now().UTC())
	labels["instance"] = name
	labels["template"] = template.UUID
	labels["ssh_user"] = cfg.UTM.User
	labels["ssh_port"] = strconv.Itoa(port)
	labels["work_root"] = cfg.UTM.WorkRoot
	labels["state"] = "clone-pending"
	labels["mac"] = mac
	server := Server{Provider: providerName, Name: name, Status: "starting", Labels: labels}
	target := provisionalTarget(cfg, keyPath, port)
	providerScope := templateScope(template.UUID)
	if err := claimLeaseForRepoProviderScopePondEndpoint(leaseID, slug, providerScope, cfg.Pond, req.Repo.Root, cfg.IdleTimeout, req.Reclaim, server, target); err != nil {
		return LeaseTarget{}, err
	}
	keepKey = true
	claimCreated := true
	var clone utmVM
	rollback := func(cause error) error {
		var uncertain *cloneOutcomeUncertainError
		if errors.As(cause, &uncertain) {
			server.Status = "unknown"
			server.Labels["state"] = "clone-uncertain"
			server.Labels["recovery_name"] = uncertain.name
			_ = updateLeaseClaimEndpoint(leaseID, server, target)
			fmt.Fprintf(b.rt.Stderr, "warning: UTM clone outcome is uncertain lease=%s name=%s; claim and key retained for manual reconciliation; do not retry blindly\n", leaseID, uncertain.name)
			return cause
		}
		if req.Keep {
			return cause
		}
		var cleanupErr error
		if clone.UUID != "" {
			cleanupErr = b.removeVM(context.Background(), client, clone.UUID, cfg.UTM.ShutdownTimeout)
		}
		if cleanupErr == nil && claimCreated {
			removeLeaseClaim(leaseID)
			removeStoredTestboxKey(leaseID)
			keepKey = false
		}
		return errors.Join(cause, cleanupErr)
	}

	unlock, err := lockUTMOperations(ctx)
	if err != nil {
		return LeaseTarget{}, rollback(err)
	}
	clone, err = client.clone(ctx, template.UUID, name, cfg.UTM.StartupTimeout)
	if err == nil {
		server.CloudID = clone.UUID
		server.Status = "starting"
		server.Labels["state"] = "configuring"
		server.Labels["instance_uuid"] = clone.UUID
		target.HostKeyAlias = hostKeyAlias(clone.UUID)
		err = updateLeaseClaimEndpoint(leaseID, server, target)
	}
	if err == nil && req.OnAcquired != nil {
		err = req.OnAcquired(LeaseTarget{Server: server, SSH: target, LeaseID: leaseID})
	}
	if err == nil {
		request := configureRequest{MAC: mac, SSHPort: port, CPUs: cfg.UTM.CPUs, MemoryMiB: cfg.UTM.MemoryMiB}
		var configured scriptingVM
		configured, err = client.configure(ctx, clone.UUID, request)
		if err == nil {
			err = validateLeaseConfiguration(configured, request)
		}
	}
	if err == nil {
		err = client.start(ctx, clone.UUID)
	}
	unlock()
	if err != nil {
		return LeaseTarget{}, rollback(err)
	}

	fmt.Fprintf(b.rt.Stderr, "provisioning provider=%s lease=%s slug=%s template=%s vm=%s port=%d keep=%v\n", providerName, leaseID, slug, template.Name, clone.UUID, port, req.Keep)
	if err := b.waitForBootstrapWithColdRecovery(ctx, client, clone.UUID, cfg, port, manifest); err != nil {
		return LeaseTarget{}, rollback(err)
	}
	cfg.SSHKey = keyPath
	readyTarget, err := b.bootstrapGuest(ctx, cfg, port, manifest, keyPath, publicKey, leaseID, clone.UUID)
	if err != nil {
		return LeaseTarget{}, rollback(err)
	}
	if err := waitForSSHReady(ctx, &readyTarget, b.rt.Stderr, "utm windows bootstrap", cfg.UTM.StartupTimeout); err != nil {
		return LeaseTarget{}, rollback(err)
	}
	server.Status = "ready"
	server.Labels = touchDirectLeaseLabels(server.Labels, cfg, "ready", time.Now().UTC())
	server.Labels["instance"] = name
	server.Labels["instance_uuid"] = clone.UUID
	server.Labels["template"] = template.UUID
	server.Labels["ssh_user"] = cfg.UTM.User
	server.Labels["ssh_port"] = strconv.Itoa(port)
	server.Labels["work_root"] = cfg.UTM.WorkRoot
	server.Labels["mac"] = mac
	server.PublicNet.IPv4.IP = sshHost
	server.ServerType.Name = template.Name
	if err := updateLeaseClaimEndpoint(leaseID, server, readyTarget); err != nil {
		return LeaseTarget{}, rollback(err)
	}
	fmt.Fprintf(b.rt.Stderr, "provisioned lease=%s vm=%s state=ready ssh=%s:%d\n", leaseID, clone.UUID, sshHost, port)
	return LeaseTarget{Server: server, SSH: readyTarget, LeaseID: leaseID}, nil
}

func (b *backend) Resolve(ctx context.Context, req ResolveRequest) (LeaseTarget, error) {
	cfg := b.configForRun()
	claim, vm, err := b.resolveVM(ctx, req.ID)
	if err != nil {
		return LeaseTarget{}, err
	}
	server := serverFromVM(vm, claim, cfg)
	if req.ReleaseOnly || (req.StatusOnly && !req.ReadyProbe) {
		return LeaseTarget{Server: server, LeaseID: claim.LeaseID}, nil
	}
	if claim.LeaseID == "" {
		return LeaseTarget{}, exit(4, "UTM VM %q has no Crabbox lease claim; use --reclaim explicitly before reuse", vm.Name)
	}
	if err := requireExactClaim(claim.LeaseID, vm.UUID); err != nil {
		return LeaseTarget{}, err
	}
	if vm.Status == "stopped" {
		if err := b.client(cfg).start(ctx, vm.UUID); err != nil {
			return LeaseTarget{}, err
		}
	}
	port, err := claimSSHPort(claim)
	if err != nil {
		return LeaseTarget{}, err
	}
	keyPath, err := testboxKeyPath(claim.LeaseID)
	if err != nil {
		return LeaseTarget{}, err
	}
	cfg.SSHKey = keyPath
	target := sshTargetFromConfig(cfg, sshHost)
	target.Port = strconv.Itoa(port)
	target.FallbackPorts = nil
	target.HostKeyAlias = hostKeyAlias(vm.UUID)
	target.ReadyCheck = nativeWindowsReadyCheck()
	if err := useLeaseKnownHosts(&target, claim.LeaseID); err != nil {
		return LeaseTarget{}, err
	}
	if err := waitForSSHReady(ctx, &target, b.rt.Stderr, "utm ssh", cfg.UTM.StartupTimeout); err != nil {
		return LeaseTarget{}, err
	}
	server.Status = "ready"
	server.PublicNet.IPv4.IP = sshHost
	return LeaseTarget{Server: server, SSH: target, LeaseID: claim.LeaseID}, nil
}

func (b *backend) List(ctx context.Context, _ ListRequest) ([]LeaseView, error) {
	cfg := b.configForRun()
	vms, err := b.client(cfg).list(ctx)
	if err != nil {
		return nil, err
	}
	claims, err := providerClaims()
	if err != nil {
		return nil, err
	}
	views := make([]LeaseView, 0, len(claims))
	byUUID := make(map[string]utmVM, len(vms))
	for _, vm := range vms {
		byUUID[strings.ToUpper(vm.UUID)] = vm
	}
	for _, claim := range claims {
		vm, ok := byUUID[strings.ToUpper(claim.CloudID)]
		if !ok {
			vm = utmVM{UUID: claim.CloudID, Name: claim.Labels["instance"], Status: "missing"}
		}
		views = append(views, serverFromVM(vm, claim, cfg))
	}
	return views, nil
}

func (b *backend) ReleaseLease(ctx context.Context, req ReleaseLeaseRequest) error {
	leaseID := strings.TrimSpace(req.Lease.LeaseID)
	if leaseID == "" {
		leaseID = strings.TrimSpace(req.Lease.Server.Labels["lease"])
	}
	claim, ok, exact, err := resolveLeaseClaimForProviderWithExact(leaseID)
	if err != nil {
		return err
	}
	if !ok || !exact || claim.LeaseID != leaseID {
		return exit(4, "UTM lease not found: %s", leaseID)
	}
	vmID := strings.TrimSpace(claim.CloudID)
	if err := requireExactClaim(leaseID, vmID); err != nil {
		return err
	}
	cfg := b.configForRun()
	if err := b.removeVM(ctx, b.client(cfg), vmID, cfg.UTM.ShutdownTimeout); err != nil {
		return err
	}
	removeLeaseClaim(leaseID)
	removeStoredTestboxKey(leaseID)
	return nil
}

func (b *backend) ReleaseLeaseMessage(lease LeaseTarget) string {
	return fmt.Sprintf("released lease=%s vm=%s", lease.LeaseID, blank(lease.Server.CloudID, "-"))
}

func (b *backend) Cleanup(ctx context.Context, req CleanupRequest) error {
	cfg := b.configForRun()
	client := b.client(cfg)
	vms, err := client.list(ctx)
	if err != nil {
		return err
	}
	claims, err := providerClaims()
	if err != nil {
		return err
	}
	byUUID := make(map[string]utmVM, len(vms))
	for _, vm := range vms {
		byUUID[strings.ToUpper(vm.UUID)] = vm
	}
	removed := 0
	claimsRemoved := 0
	now := time.Now().UTC()
	for _, claim := range claims {
		if strings.EqualFold(claim.Labels["state"], "clone-uncertain") && strings.TrimSpace(claim.CloudID) == "" {
			fmt.Fprintf(b.rt.Stderr, "skip lease=%s name=%s reason=clone outcome requires manual reconciliation\n", claim.LeaseID, claim.Labels["recovery_name"])
			continue
		}
		vm, exists := byUUID[strings.ToUpper(claim.CloudID)]
		if !exists {
			if req.DryRun {
				fmt.Fprintf(b.rt.Stdout, "would remove claim lease=%s reason=missing vm\n", claim.LeaseID)
				continue
			}
			removeLeaseClaim(claim.LeaseID)
			removeStoredTestboxKey(claim.LeaseID)
			claimsRemoved++
			continue
		}
		remove, reason := shouldCleanup(claim, vm, now)
		if !remove {
			fmt.Fprintf(b.rt.Stderr, "skip vm=%s lease=%s reason=%s\n", vm.UUID, claim.LeaseID, reason)
			continue
		}
		if err := requireExactClaim(claim.LeaseID, vm.UUID); err != nil {
			return err
		}
		if req.DryRun {
			fmt.Fprintf(b.rt.Stdout, "would remove vm=%s lease=%s reason=%s\n", vm.UUID, claim.LeaseID, reason)
			continue
		}
		if err := b.removeVM(ctx, client, vm.UUID, cfg.UTM.ShutdownTimeout); err != nil {
			return err
		}
		removeLeaseClaim(claim.LeaseID)
		removeStoredTestboxKey(claim.LeaseID)
		removed++
	}
	if !req.DryRun {
		fmt.Fprintf(b.rt.Stdout, "utm cleanup removed=%d claims_removed=%d checked=%d\n", removed, claimsRemoved, len(claims))
	}
	return nil
}

func (b *backend) Touch(_ context.Context, req TouchRequest) (Server, error) {
	server := req.Lease.Server
	if server.Labels == nil {
		server.Labels = map[string]string{}
	}
	original := server.Labels
	server.Labels = touchDirectLeaseLabels(original, b.configForRun(), req.State, time.Now().UTC())
	for _, key := range []string{"instance", "instance_uuid", "template", "ssh_user", "ssh_port", "work_root", "mac", "recovery_name"} {
		if value := strings.TrimSpace(original[key]); value != "" {
			server.Labels[key] = value
		}
	}
	return server, nil
}

func (b *backend) resolveVM(ctx context.Context, identifier string) (LeaseClaim, utmVM, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return LeaseClaim{}, utmVM{}, exit(2, "provider=%s requires --id", providerName)
	}
	claims, err := providerClaims()
	if err != nil {
		return LeaseClaim{}, utmVM{}, err
	}
	var selected LeaseClaim
	for _, claim := range claims {
		if claim.LeaseID == identifier || normalizeLeaseSlug(claim.Slug) == normalizeLeaseSlug(identifier) || strings.EqualFold(claim.CloudID, identifier) || claim.Labels["instance"] == identifier {
			if selected.LeaseID != "" && selected.LeaseID != claim.LeaseID {
				return LeaseClaim{}, utmVM{}, exit(4, "multiple UTM leases match %q", identifier)
			}
			selected = claim
		}
	}
	if selected.LeaseID == "" {
		return LeaseClaim{}, utmVM{}, exit(4, "UTM lease not found: %s", identifier)
	}
	vms, err := b.client(b.configForRun()).list(ctx)
	if err != nil {
		return LeaseClaim{}, utmVM{}, err
	}
	vm, found, err := findUTMVM(vms, selected.CloudID)
	if err != nil {
		return LeaseClaim{}, utmVM{}, err
	}
	if !found {
		return LeaseClaim{}, utmVM{}, exit(4, "UTM VM %s from lease %s no longer exists", selected.CloudID, selected.LeaseID)
	}
	return selected, vm, nil
}

func (b *backend) removeVM(ctx context.Context, client utmClient, id string, timeout time.Duration) error {
	state, err := client.status(ctx, id)
	if err != nil {
		return err
	}
	if state != "stopped" {
		_ = client.stop(ctx, id, "request")
		if err := waitForUTMState(ctx, client, id, "stopped", minDuration(timeout, 30*time.Second)); err != nil {
			_ = client.stop(ctx, id, "force")
			if forceErr := waitForUTMState(ctx, client, id, "stopped", minDuration(timeout, 30*time.Second)); forceErr != nil {
				_ = client.stop(ctx, id, "kill")
				if killErr := waitForUTMState(ctx, client, id, "stopped", timeout); killErr != nil {
					return killErr
				}
			}
		}
	}
	if err := client.delete(ctx, id); err != nil {
		return err
	}
	vms, err := client.list(ctx)
	if err != nil {
		return err
	}
	if _, found, err := findUTMVM(vms, id); err != nil {
		return err
	} else if found {
		return exit(5, "UTM VM %s still exists after delete", id)
	}
	return nil
}

func (b *backend) waitForBootstrapWithColdRecovery(ctx context.Context, client utmClient, vmID string, cfg Config, port int, manifest templateManifest) error {
	if err := waitForBootstrapSSH(ctx, cfg, port, manifest, cfg.UTM.StartupTimeout); err == nil {
		return nil
	}
	state, statusErr := client.status(ctx, vmID)
	if statusErr != nil || state != "running" {
		return exit(5, "UTM Windows bootstrap SSH did not become ready and VM state=%s", blank(state, "unknown"))
	}
	fmt.Fprintf(b.rt.Stderr, "recovery=cold_start_after_ssh_timeout vm=%s\n", vmID)
	_ = client.stop(ctx, vmID, "force")
	if err := waitForUTMState(ctx, client, vmID, "stopped", cfg.UTM.ShutdownTimeout); err != nil {
		return err
	}
	if err := client.start(ctx, vmID); err != nil {
		return err
	}
	return waitForBootstrapSSH(ctx, cfg, port, manifest, cfg.UTM.StartupTimeout)
}

func waitForBootstrapSSH(ctx context.Context, cfg Config, port int, manifest templateManifest, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		client, err := dialWindowsSSH(ctx, sshHost, port, cfg.UTM.User, cfg.UTM.BootstrapKey, manifest.BootstrapHostKeySHA256)
		if err == nil {
			_ = client.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return exit(5, "timed out waiting for UTM template SSH on %s:%d: %v", sshHost, port, lastErr)
		}
		if err := sleepContext(ctx, 2*time.Second); err != nil {
			return err
		}
	}
}

func resolveTemplate(vms []utmVM, configured string, manifest templateManifest) (utmVM, error) {
	configured = strings.TrimSpace(configured)
	var matches []utmVM
	for _, vm := range vms {
		configuredMatch := strings.EqualFold(vm.UUID, configured) || vm.Name == configured
		manifestMatch := strings.EqualFold(vm.UUID, manifest.TemplateUUID) && vm.Name == manifest.TemplateName
		if configuredMatch && manifestMatch {
			matches = append(matches, vm)
		}
	}
	if len(matches) != 1 {
		return utmVM{}, exit(2, "UTM template %q does not uniquely match manifest name=%q uuid=%s", configured, manifest.TemplateName, manifest.TemplateUUID)
	}
	return matches[0], nil
}

func validateTemplateConfiguration(vm scriptingVM, manifest templateManifest) error {
	cfg := vm.Configuration
	if !strings.EqualFold(vm.ID, manifest.TemplateUUID) || vm.Name != manifest.TemplateName {
		return exit(2, "UTM template scripting identity does not match manifest")
	}
	fingerprint, err := templateConfigurationSHA256(vm)
	if err != nil {
		return exit(2, "fingerprint UTM template configuration: %v", err)
	}
	if fingerprint != strings.TrimSpace(manifest.ConfigurationSHA256) {
		return exit(2, "UTM template configuration fingerprint mismatch: manifest=%s actual=%s", manifest.ConfigurationSHA256, fingerprint)
	}
	if !strings.EqualFold(vm.Backend, "qemu") || !strings.EqualFold(cfg.Architecture, "aarch64") || !strings.EqualFold(cfg.Machine, "virt") || !cfg.Hypervisor || !cfg.UEFI {
		return exit(2, "UTM template must use QEMU aarch64 virt with HVF and UEFI")
	}
	if len(cfg.Displays) != 1 || !strings.EqualFold(cfg.Displays[0].Hardware, "virtio-ramfb") {
		return exit(2, "UTM template must use exactly one virtio-ramfb display")
	}
	if len(cfg.QEMUAdditionalArguments) != 0 {
		return exit(2, "UTM template must not contain additional QEMU arguments")
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.DirectoryShareMode), "none") {
		return exit(2, "UTM template directory sharing must be disabled")
	}
	if len(cfg.NetworkInterfaces) != 1 || !strings.EqualFold(cfg.NetworkInterfaces[0].Hardware, "virtio-net-pci") {
		return exit(2, "UTM template must use exactly one virtio-net-pci network interface")
	}
	writableNVMe := 0
	for _, drive := range cfg.Drives {
		if drive.Removable {
			return exit(2, "UTM template must not have removable installer media")
		}
		if strings.EqualFold(drive.Interface, "NVMe") {
			writableNVMe++
		}
	}
	if writableNVMe != 1 {
		return exit(2, "UTM template must have exactly one NVMe system disk")
	}
	return nil
}

func templateConfigurationSHA256(vm scriptingVM) (string, error) {
	record := struct {
		Backend       string                 `json:"backend"`
		Configuration scriptingConfiguration `json:"configuration"`
	}{
		Backend:       strings.ToLower(strings.TrimSpace(vm.Backend)),
		Configuration: vm.Configuration,
	}
	data, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", digest[:]), nil
}

func validateLeaseConfiguration(vm scriptingVM, request configureRequest) error {
	cfg := vm.Configuration
	if vm.Status != "stopped" || !strings.EqualFold(vm.Backend, "qemu") {
		return exit(2, "configured UTM lease must remain a stopped QEMU VM")
	}
	if cfg.CPUCores != request.CPUs || cfg.Memory != request.MemoryMiB {
		return exit(2, "configured UTM lease resources do not match request")
	}
	if len(cfg.QEMUAdditionalArguments) != 0 {
		return exit(2, "configured UTM lease retained additional QEMU arguments")
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.DirectoryShareMode), "none") {
		return exit(2, "configured UTM lease retained directory sharing")
	}
	if len(cfg.NetworkInterfaces) != 1 {
		return exit(2, "configured UTM lease must have exactly one network interface")
	}
	network := cfg.NetworkInterfaces[0]
	if !strings.EqualFold(network.Address, request.MAC) || !strings.EqualFold(network.Mode, "emulated") || len(network.PortForwards) != 1 {
		return exit(2, "configured UTM lease network does not match request")
	}
	forward := network.PortForwards[0]
	if !strings.EqualFold(forward.Protocol, "TCP") || forward.HostAddress != sshHost || forward.HostPort != request.SSHPort || forward.GuestAddress != "" || forward.GuestPort != 22 {
		return exit(2, "configured UTM lease SSH forwarding does not match request")
	}
	return nil
}

func serverFromVM(vm utmVM, claim LeaseClaim, cfg Config) Server {
	labels := map[string]string{}
	for key, value := range claim.Labels {
		labels[key] = value
	}
	labels["crabbox"] = "true"
	labels["provider"] = providerName
	if labels["instance"] == "" {
		labels["instance"] = vm.Name
	}
	if labels["instance_uuid"] == "" {
		labels["instance_uuid"] = vm.UUID
	}
	if labels["lease"] == "" {
		labels["lease"] = claim.LeaseID
	}
	if labels["slug"] == "" {
		labels["slug"] = claim.Slug
	}
	status := vm.Status
	if status == "running" && labels["state"] == "ready" {
		status = "ready"
	}
	server := Server{CloudID: vm.UUID, Provider: providerName, Name: vm.Name, Status: status, Labels: labels}
	if claim.SSHPort > 0 {
		server.PublicNet.IPv4.IP = sshHost
	}
	server.ServerType.Name = blank(labels["template"], cfg.UTM.Template)
	return server
}

func providerClaims() ([]LeaseClaim, error) {
	claims, err := listLeaseClaims()
	if err != nil {
		return nil, err
	}
	out := make([]LeaseClaim, 0, len(claims))
	for _, claim := range claims {
		if claim.Provider == providerName {
			out = append(out, claim)
		}
	}
	return out, nil
}

func requireExactClaim(leaseID, vmID string) error {
	claim, ok, exact, err := resolveLeaseClaimForProviderWithExact(leaseID)
	if err != nil {
		return err
	}
	if !ok || !exact || claim.LeaseID != leaseID || !strings.EqualFold(strings.TrimSpace(claim.CloudID), strings.TrimSpace(vmID)) || !strings.EqualFold(claim.Labels["instance_uuid"], vmID) {
		return exit(4, "UTM lease %q has no exact local claim bound to VM %q", leaseID, vmID)
	}
	return nil
}

func provisionalTarget(cfg Config, keyPath string, port int) SSHTarget {
	target := sshTargetFromConfig(cfg, sshHost)
	target.Key = keyPath
	target.Port = strconv.Itoa(port)
	target.FallbackPorts = nil
	return target
}

func claimSSHPort(claim LeaseClaim) (int, error) {
	port := claim.SSHPort
	if port == 0 {
		port, _ = strconv.Atoi(strings.TrimSpace(claim.Labels["ssh_port"]))
	}
	if port < 1 || port > 65535 {
		return 0, exit(4, "UTM lease %s has no valid SSH port", claim.LeaseID)
	}
	return port, nil
}

func randomMAC() (string, error) {
	var value [6]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[0] = (value[0] | 2) & 0xfe
	return net.HardwareAddr(value[:]).String(), nil
}

func hostKeyAlias(vmID string) string {
	return "crabbox-utm-" + strings.ToLower(strings.TrimSpace(vmID))
}

func templateScope(uuid string) string {
	return "template:" + strings.ToLower(strings.TrimSpace(uuid))
}

func nativeWindowsReadyCheck() string {
	return powershellCommand(`if (-not (Test-Path -LiteralPath 'C:\ProgramData\crabbox\setup-complete')) { exit 1 }; git --version | Out-Null; tar --version | Out-Null`)
}

func shouldCleanup(claim LeaseClaim, vm utmVM, now time.Time) (bool, string) {
	if strings.EqualFold(claim.Labels["keep"], "true") {
		return false, "keep=true"
	}
	if vm.Status == "stopped" {
		return true, "vm stopped"
	}
	lastUsed, err := time.Parse(time.RFC3339, strings.TrimSpace(claim.LastUsedAt))
	if err != nil || lastUsed.IsZero() || claim.IdleTimeoutSeconds <= 0 {
		return false, "claim active"
	}
	if now.After(lastUsed.Add(time.Duration(claim.IdleTimeoutSeconds) * time.Second).Add(12 * time.Hour)) {
		return true, "claim expired"
	}
	return false, "claim active"
}

func serversForSlugAllocation(_ []utmVM) ([]Server, error) {
	claims, err := providerClaims()
	if err != nil {
		return nil, err
	}
	servers := make([]Server, 0, len(claims))
	for _, claim := range claims {
		servers = append(servers, Server{CloudID: claim.CloudID, Provider: providerName, Name: claim.Labels["instance"], Labels: claim.Labels})
	}
	return servers, nil
}

func requireHost() error {
	if hostOS != "darwin" || hostArch != "arm64" {
		return exit(2, "provider=%s requires an Apple Silicon macOS host", providerName)
	}
	return nil
}

func requireUTMVersion(version string) error {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) < 2 {
		return exit(2, "unsupported utmctl version %q; require 4.7.4 or newer", version)
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	patch := 0
	if len(parts) > 2 {
		patchText := strings.TrimLeftFunc(parts[2], func(r rune) bool { return r < '0' || r > '9' })
		patchDigits := strings.TrimRightFunc(patchText, func(r rune) bool { return r < '0' || r > '9' })
		patch, _ = strconv.Atoi(patchDigits)
	}
	if majorErr != nil || minorErr != nil || major < 4 || (major == 4 && (minor < 7 || (minor == 7 && patch < 4))) {
		return exit(2, "unsupported utmctl version %q; require 4.7.4 or newer", version)
	}
	return nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}
