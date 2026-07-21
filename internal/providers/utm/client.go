package utm

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	maxUTMOutputBytes = 1 << 20
	// UTM 4.7 cannot coerce newly constructed nested JXA records (notably port
	// forwards) back into its typed configuration record. ScriptingBridge keeps
	// UTM's public Apple-event dictionary and enum descriptors intact while the
	// ordinary JXA application API remains useful for read-only inspection.
	utmScript = `
ObjC.import('Foundation');
ObjC.import('ScriptingBridge');

function findVM(app, identifier) {
  const matches = app.virtualMachines().filter(vm => vm.id() === identifier || vm.name() === identifier);
  if (matches.length !== 1) throw new Error('expected exactly one UTM VM for ' + identifier + ', found ' + matches.length);
  return matches[0];
}
function describe(vm) {
  return { id: vm.id(), name: vm.name(), status: String(vm.status()), backend: String(vm.backend()), configuration: vm.configuration() };
}
function invoke0(object, name) {
  return object.performSelector($.NSSelectorFromString(name));
}
function fourCC(value) {
  return ((value.charCodeAt(0) << 24) | (value.charCodeAt(1) << 16) | (value.charCodeAt(2) << 8) | value.charCodeAt(3)) >>> 0;
}
function setDictionaryValue(dictionary, key, value) {
  dictionary.setObjectForKey(value, $(key));
}
function configureVM(identifier, request) {
  const app = $.SBApplication.applicationWithBundleIdentifier('com.utmapp.UTM');
  const vms = invoke0(app, 'virtualMachines');
  let vm = null;
  for (let index = 0; index < Number(vms.count); index++) {
    const candidate = vms.objectAtIndex(index);
    if (ObjC.unwrap(invoke0(candidate, 'id')) === identifier) vm = candidate;
  }
  if (!vm) throw new Error('UTM ScriptingBridge VM not found: ' + identifier);
  const original = invoke0(invoke0(vm, 'configuration'), 'get');
  const cfg = $.NSMutableDictionary.dictionaryWithDictionary(original);
  const originalNetworks = cfg.objectForKey('networkInterfaces');
  if (Number(originalNetworks.count) !== 1) throw new Error('UTM VM must have exactly one network interface');
  const network = $.NSMutableDictionary.dictionaryWithDictionary(originalNetworks.objectAtIndex(0));
  setDictionaryValue(network, 'address', $(request.mac));
  setDictionaryValue(network, 'mode', $.NSAppleEventDescriptor.descriptorWithEnumCode(fourCC('EmUd')));
  const forward = $.NSMutableDictionary.dictionary;
  setDictionaryValue(forward, 'protocol', $.NSAppleEventDescriptor.descriptorWithEnumCode(fourCC('TcPp')));
  setDictionaryValue(forward, 'hostAddress', $('127.0.0.1'));
  setDictionaryValue(forward, 'hostPort', $(request.sshPort));
  setDictionaryValue(forward, 'guestAddress', $(''));
  setDictionaryValue(forward, 'guestPort', $(22));
  setDictionaryValue(network, 'portForwards', $.NSArray.arrayWithObject(forward));
  setDictionaryValue(cfg, 'networkInterfaces', $.NSArray.arrayWithObject(network));
  setDictionaryValue(cfg, 'cpuCores', $(request.cpus));
  setDictionaryValue(cfg, 'memory', $(request.memoryMiB));
  setDictionaryValue(cfg, 'qemuAdditionalArguments', $.NSArray.array);
  setDictionaryValue(cfg, 'directoryShareMode', $.NSAppleEventDescriptor.descriptorWithEnumCode(fourCC('SmOf')));
  vm.performSelectorWithObject($.NSSelectorFromString('updateConfigurationWith:'), cfg);
  const scriptingError = app.lastError;
  if (scriptingError && !scriptingError.isNil()) throw new Error(ObjC.unwrap(scriptingError.localizedDescription));
}
function run(argv) {
  const action = argv[0];
  const identifier = argv[1] || '';
  const app = Application('UTM');
  if (action === 'inspect') return JSON.stringify(describe(findVM(app, identifier)));
  if (action === 'configure') {
    const request = JSON.parse(argv[2]);
    const vm = findVM(app, identifier);
    if (String(vm.status()) !== 'stopped') throw new Error('UTM VM must be stopped before configuration');
    if (String(vm.backend()) !== 'qemu') throw new Error('UTM VM backend must be qemu');
    const cfg = vm.configuration();
    if (!Array.isArray(cfg.networkInterfaces) || cfg.networkInterfaces.length !== 1) throw new Error('UTM VM must have exactly one network interface');
    configureVM(vm.id(), request);
    return JSON.stringify(describe(findVM(app, identifier)));
  }
  throw new Error('unknown UTM scripting action: ' + action);
}
`
)

type utmVM struct {
	UUID   string
	Status string
	Name   string
}

type cloneOutcomeUncertainError struct {
	name  string
	cause error
}

func (e *cloneOutcomeUncertainError) Error() string { return e.cause.Error() }
func (e *cloneOutcomeUncertainError) Unwrap() error { return e.cause }

func uncertainCloneOutcome(name string, cause error) error {
	return &cloneOutcomeUncertainError{name: name, cause: cause}
}

type scriptingVM struct {
	ID            string                 `json:"id"`
	Name          string                 `json:"name"`
	Status        string                 `json:"status"`
	Backend       string                 `json:"backend"`
	Configuration scriptingConfiguration `json:"configuration"`
}

type scriptingConfiguration struct {
	UEFI                    bool                `json:"uefi"`
	Architecture            string              `json:"architecture"`
	DirectoryShareMode      string              `json:"directoryShareMode"`
	Machine                 string              `json:"machine"`
	Hypervisor              bool                `json:"hypervisor"`
	Memory                  int                 `json:"memory"`
	CPUCores                int                 `json:"cpuCores"`
	QEMUAdditionalArguments []scriptingArgument `json:"qemuAdditionalArguments"`
	NetworkInterfaces       []scriptingNetwork  `json:"networkInterfaces"`
	Drives                  []scriptingDrive    `json:"drives"`
	Displays                []scriptingDisplay  `json:"displays"`
}

type scriptingArgument struct {
	ArgumentString string `json:"argumentString"`
}

type scriptingNetwork struct {
	Address      string                 `json:"address"`
	Hardware     string                 `json:"hardware"`
	Mode         string                 `json:"mode"`
	PortForwards []scriptingPortForward `json:"portForwards"`
}

type scriptingPortForward struct {
	Protocol     string `json:"protocol"`
	HostAddress  string `json:"hostAddress"`
	HostPort     int    `json:"hostPort"`
	GuestAddress string `json:"guestAddress"`
	GuestPort    int    `json:"guestPort"`
}

type scriptingDrive struct {
	ID        string `json:"id"`
	Removable bool   `json:"removable"`
	Interface string `json:"interface"`
}

type scriptingDisplay struct {
	Hardware string `json:"hardware"`
}

type configureRequest struct {
	MAC       string `json:"mac"`
	SSHPort   int    `json:"sshPort"`
	CPUs      int    `json:"cpus"`
	MemoryMiB int    `json:"memoryMiB"`
}

type utmClient struct {
	cfg Config
	rt  Runtime
}

func (c utmClient) cliPath() string {
	configured := strings.TrimSpace(c.cfg.UTM.CLIPath)
	if configured == "" {
		configured = "utmctl"
	}
	if strings.ContainsRune(configured, os.PathSeparator) {
		return configured
	}
	if path, err := exec.LookPath(configured); err == nil {
		return path
	}
	const appCLI = "/Applications/UTM.app/Contents/MacOS/utmctl"
	if _, err := os.Stat(appCLI); err == nil {
		return appCLI
	}
	return configured
}

func (c utmClient) command(ctx context.Context, args ...string) (LocalCommandResult, error) {
	return c.rt.Exec.Run(ctx, LocalCommandRequest{
		Name:                   c.cliPath(),
		Args:                   args,
		MaxCapturedOutputBytes: maxUTMOutputBytes,
		CancelGracePeriod:      2 * time.Second,
	})
}

func (c utmClient) version(ctx context.Context) (string, error) {
	result, err := c.command(ctx, "version")
	if err != nil {
		return "", commandError("utmctl version", result, err)
	}
	version := strings.TrimSpace(result.Stdout)
	if version == "" {
		return "", exit(2, "utmctl version returned empty output")
	}
	return firstLine(version), nil
}

func (c utmClient) list(ctx context.Context) ([]utmVM, error) {
	result, err := c.command(ctx, "list")
	if err != nil {
		return nil, commandError("utmctl list", result, err)
	}
	vms, err := parseUTMList(result.Stdout)
	if err != nil {
		return nil, err
	}
	return vms, nil
}

func parseUTMList(output string) ([]utmVM, error) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	vms := make([]utmVM, 0, len(lines))
	headerSeen := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !headerSeen {
			if strings.HasPrefix(strings.TrimSpace(line), "UUID") {
				headerSeen = true
				continue
			}
			return nil, exit(2, "parse utmctl list: missing UUID header")
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || !validUUID.MatchString(fields[0]) {
			return nil, exit(2, "parse utmctl list row %q", strings.TrimSpace(line))
		}
		remainder := strings.TrimSpace(line)
		remainder = strings.TrimSpace(strings.TrimPrefix(remainder, fields[0]))
		remainder = strings.TrimSpace(strings.TrimPrefix(remainder, fields[1]))
		if remainder == "" {
			return nil, exit(2, "parse utmctl list name from %q", strings.TrimSpace(line))
		}
		vms = append(vms, utmVM{UUID: fields[0], Status: normalizeUTMState(fields[1]), Name: remainder})
	}
	if !headerSeen {
		return nil, exit(2, "parse utmctl list: empty output")
	}
	return vms, nil
}

func (c utmClient) status(ctx context.Context, identifier string) (string, error) {
	result, err := c.command(ctx, "status", identifier)
	if err != nil {
		return "", commandError("utmctl status", result, err)
	}
	state := normalizeUTMState(firstLine(result.Stdout))
	if state == "" || state == "unknown" {
		return "", exit(2, "utmctl status for %s returned %q", identifier, strings.TrimSpace(result.Stdout))
	}
	return state, nil
}

func (c utmClient) clone(ctx context.Context, source, name string, timeout time.Duration) (utmVM, error) {
	before, err := c.list(ctx)
	if err != nil {
		return utmVM{}, err
	}
	beforeIDs := make(map[string]struct{}, len(before))
	for _, vm := range before {
		beforeIDs[strings.ToUpper(vm.UUID)] = struct{}{}
		if vm.Name == name {
			return utmVM{}, exit(4, "refusing to overwrite existing UTM VM %q", name)
		}
	}
	result, runErr := c.command(ctx, "clone", source, "--name", name)
	if runErr != nil {
		return utmVM{}, uncertainCloneOutcome(name, commandError("utmctl clone", result, runErr))
	}
	if timeout <= 0 {
		timeout = defaultStartupTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		current, listErr := c.list(ctx)
		if listErr == nil {
			var matches []utmVM
			for _, vm := range current {
				_, existed := beforeIDs[strings.ToUpper(vm.UUID)]
				if vm.Name == name && !existed {
					matches = append(matches, vm)
				}
			}
			if len(matches) == 1 {
				return matches[0], nil
			}
			if len(matches) > 1 {
				return utmVM{}, uncertainCloneOutcome(name, exit(5, "UTM clone %q is ambiguous: %d new VMs", name, len(matches)))
			}
		}
		if time.Now().After(deadline) {
			return utmVM{}, uncertainCloneOutcome(name, exit(5, "timed out reconciling UTM clone %q; do not retry blindly", name))
		}
		if err := sleepContext(ctx, 500*time.Millisecond); err != nil {
			return utmVM{}, uncertainCloneOutcome(name, err)
		}
	}
}

func (c utmClient) start(ctx context.Context, id string) error {
	result, err := c.command(ctx, "start", id)
	if err != nil {
		return commandError("utmctl start", result, err)
	}
	return nil
}

func (c utmClient) stop(ctx context.Context, id, style string) error {
	args := []string{"stop", id}
	if style != "" {
		args = append(args, "--"+style)
	}
	result, err := c.command(ctx, args...)
	if err != nil {
		return commandError("utmctl stop", result, err)
	}
	return nil
}

func (c utmClient) delete(ctx context.Context, id string) error {
	result, err := c.command(ctx, "delete", id)
	if err != nil {
		return commandError("utmctl delete", result, err)
	}
	return nil
}

func (c utmClient) inspect(ctx context.Context, identifier string) (scriptingVM, error) {
	result, err := c.script(ctx, "inspect", identifier, "")
	if err != nil {
		return scriptingVM{}, err
	}
	return parseScriptingVM(result.Stdout)
}

func (c utmClient) configure(ctx context.Context, identifier string, request configureRequest) (scriptingVM, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return scriptingVM{}, err
	}
	result, err := c.script(ctx, "configure", identifier, string(payload))
	if err != nil {
		return scriptingVM{}, err
	}
	return parseScriptingVM(result.Stdout)
}

func (c utmClient) script(ctx context.Context, action, identifier, payload string) (LocalCommandResult, error) {
	args := []string{"-l", "JavaScript", "-", action, identifier}
	if payload != "" {
		args = append(args, payload)
	}
	result, err := c.rt.Exec.Run(ctx, LocalCommandRequest{
		Name:                   "/usr/bin/osascript",
		Args:                   args,
		Stdin:                  strings.NewReader(utmScript),
		MaxCapturedOutputBytes: maxUTMOutputBytes,
		CancelGracePeriod:      2 * time.Second,
	})
	if err != nil {
		return result, commandError("UTM scripting "+action, result, err)
	}
	return result, nil
}

func parseScriptingVM(output string) (scriptingVM, error) {
	var vm scriptingVM
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &vm); err != nil {
		return scriptingVM{}, exit(2, "parse UTM scripting response: %v", err)
	}
	if !validUUID.MatchString(vm.ID) || strings.TrimSpace(vm.Name) == "" {
		return scriptingVM{}, exit(2, "UTM scripting response is missing VM identity")
	}
	vm.Status = normalizeUTMState(vm.Status)
	return vm, nil
}

func findUTMVM(vms []utmVM, identifier string) (utmVM, bool, error) {
	identifier = strings.TrimSpace(identifier)
	var matches []utmVM
	for _, vm := range vms {
		if strings.EqualFold(vm.UUID, identifier) || vm.Name == identifier {
			matches = append(matches, vm)
		}
	}
	if len(matches) > 1 {
		return utmVM{}, false, exit(4, "multiple UTM VMs match %q", identifier)
	}
	if len(matches) == 0 {
		return utmVM{}, false, nil
	}
	return matches[0], true, nil
}

func waitForUTMState(ctx context.Context, client utmClient, id, wanted string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		state, err := client.status(ctx, id)
		if err == nil && state == wanted {
			return nil
		}
		if time.Now().After(deadline) {
			return exit(5, "timed out waiting for UTM VM %s state=%s", id, wanted)
		}
		if err := sleepContext(ctx, time.Second); err != nil {
			return err
		}
	}
}

func commandError(action string, result LocalCommandResult, err error) error {
	code := result.ExitCode
	if code == 0 {
		code = 1
	}
	detail := strings.TrimSpace(result.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(result.Stdout)
	}
	if detail != "" {
		return exit(code, "%s failed: %v: %s", action, err, detail)
	}
	return exit(code, "%s failed: %v", action, err)
}

func firstLine(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.IndexByte(value, '\n'); index >= 0 {
		value = value[:index]
	}
	return strings.TrimSpace(value)
}

func normalizeUTMState(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "started":
		return "running"
	case "starting", "stopping", "stopped", "paused", "pausing", "resuming", "running":
		return value
	default:
		return "unknown"
	}
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}

func reserveLoopbackPort() (int, error) {
	listener, err := netListenLoopback("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, exit(2, "reserve UTM SSH port: %v", err)
	}
	defer listener.Close()
	_, rawPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 {
		return 0, errors.New("invalid reserved UTM SSH port")
	}
	return port, nil
}

// Variable keeps port allocation replaceable in unit tests.
var netListenLoopback = net.Listen
