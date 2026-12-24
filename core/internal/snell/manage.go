package snell

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Listener struct {
	Port            int
	Primary         bool
	Listen          string
	ListenHost      string
	Mode, DNS       string
	DNSServers      string
	EgressInterface string
}

func Listeners() ([]Listener, error) {
	primary, extras := ports.SnellPorts(ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir})
	if primary == 0 {
		return nil, fmt.Errorf("Snell is missing its primary listener")
	}
	ordered := append([]int{primary}, extras...)
	listeners := make([]Listener, 0, len(ordered))
	for index, port := range ordered {
		file := mainConfig
		if index != 0 {
			file = extraPath(port)
		}
		cfg, err := ReadConfig(file)
		if err != nil {
			return nil, err
		}
		rawListen, _ := ReadRawListen(file)
		listeners = append(listeners, Listener{
			Port:            port,
			Primary:         index == 0,
			Listen:          rawListen,
			ListenHost:      cfg.ListenHost,
			Mode:            cfg.Mode,
			DNS:             cfg.DNS,
			DNSServers:      cfg.DNSServers,
			EgressInterface: cfg.EgressInterface,
		})
	}
	return listeners, nil
}

func ReadListenerConfig(port int) (Config, error) {
	primary, extras := ports.SnellPorts(ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir})
	if port == 0 || port == primary {
		return ReadConfig(mainConfig)
	}
	if slices.Contains(extras, port) {
		return ReadConfig(extraPath(port))
	}
	return Config{}, fmt.Errorf("Snell listener on port %d was not found", port)
}

func ListenerConfigPath(port int, primary bool) string {
	if primary {
		return mainConfig
	}
	return extraPath(port)
}

func Settings() (map[string]string, error) {
	cfg, err := config.ParseSafeEnvFile(statePath, nil)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	return cfg, err
}

func ChangeSettings(ctx context.Context, values map[string]string) error {
	if err := validateSettings(values); err != nil {
		return err
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return saveSettings(values)
}

func validateSettings(values map[string]string) error {
	for key, value := range values {
		switch key {
		case "SNELL_CHANNEL":
			if value != "beta" && value != "stable" {
				return fmt.Errorf("Snell channel must be stable or beta")
			}
		case "SNELL_AUTO_UPDATE_POLICY":
			if value != "" && value != "all" && value != "stable-only" && value != "notify-only" {
				return fmt.Errorf("Snell auto-update policy must be all, stable-only or notify-only")
			}
		case "SNELL_LOG_LEVEL":
			if value != "" && value != "info" && value != "verbose" {
				return fmt.Errorf("Snell log level must be info or verbose")
			}
		case "SNELL_REUSE", "SNELL_TFO":
			if value != "" && value != "true" && value != "false" {
				return fmt.Errorf("Snell boolean setting %s must be true or false", key)
			}
		case "SNELL_PUBLIC_HOST":
			if value != "" && !config.IsSafeHost(value) {
				return fmt.Errorf("invalid Snell public host")
			}
		case "SNELL_NODE_NAME":
			if !ValidNodeName(value) {
				return fmt.Errorf("invalid Snell node name")
			}
		default:
			return fmt.Errorf("invalid Snell setting %s", key)
		}
	}
	return nil
}

// ValidNodeName reports whether a name can be used in Snell client config lines.
func ValidNodeName(value string) bool {
	if value == "" {
		return true
	}
	if !utf8.ValidString(value) || strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 64 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '=', ',', '#', ';', '[', ']', '"', '\'':
			return false
		}
	}
	return true
}

func saveSettings(newValues map[string]string) error {
	values, err := Settings()
	if err != nil {
		return err
	}
	for key, value := range newValues {
		values[key] = value
	}
	return config.WriteSafeEnvAtomic(statePath, values, 0o750, 0o600)
}

func ClientLines(ctx context.Context) ([]string, error) {
	listeners, err := Listeners()
	if err != nil {
		return nil, err
	}
	state, err := Settings()
	if err != nil {
		return nil, err
	}
	major := uint32(supportedMajor)
	if tag, err := installedTag(ctx); err == nil {
		if version, err := netdl.ParseVersion(tag); err == nil {
			major = version.Major()
		}
	}
	host := state["SNELL_PUBLIC_HOST"]
	if host == "" {
		host = netdl.PublicHost(ctx)
	}
	if host == "" {
		return nil, fmt.Errorf("Snell requires a public host to export client settings")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if addr, err := netip.ParseAddr(host[1 : len(host)-1]); err == nil && addr.Is6() {
			host = addr.String()
		}
	}
	base := defaultValue(state["SNELL_NODE_NAME"], fmt.Sprintf("Snell-v%d", major))
	reuse := defaultValue(state["SNELL_REUSE"], "true")
	tfo := state["SNELL_TFO"] == "true"
	var lines []string
	for _, listener := range listeners {
		name, file := base, mainConfig
		if !listener.Primary {
			name += "-" + strconv.Itoa(listener.Port)
			file = extraPath(listener.Port)
		}
		cfg, err := ReadConfig(file)
		if err != nil {
			return nil, err
		}
		parts := []string{
			fmt.Sprintf("%s = snell", name),
			host,
			strconv.Itoa(listener.Port),
			"psk=" + cfg.PSK,
			fmt.Sprintf("version=%d", major),
		}
		if major >= 6 {
			parts = append(parts, "mode="+cfg.Mode)
		}
		parts = append(parts, "reuse="+reuse)
		if tfo {
			parts = append(parts, "tfo=true")
		}
		lines = append(lines, strings.Join(parts, ", "))
	}
	return lines, nil
}

func Configure(ctx context.Context, control service.Controller, action string, next Config, client map[string]string) error {
	_, err := ConfigurePort(ctx, control, action, 0, next, client)
	return err
}

func ConfigurePort(ctx context.Context, control service.Controller, action string, targetPort int, next Config, client map[string]string) (int, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return 0, err
	}
	defer lease.Close()
	if err := validateSettings(client); err != nil {
		return 0, err
	}
	previous, err := readRegular(statePath)
	if err != nil {
		return 0, err
	}
	if len(client) != 0 {
		if err := saveSettings(client); err != nil {
			return 0, err
		}
	}
	if next == (Config{}) && action == "edit" {
		if client["SNELL_LOG_LEVEL"] != "" {
			if err := repairLocked(ctx, control); err != nil {
				return 0, errors.Join(err, restoreSettings(previous))
			}
		}
		return targetPort, nil
	}
	resolvedPort, err := configureLocked(ctx, control, action, targetPort, next)
	if err != nil && len(client) != 0 {
		return 0, errors.Join(err, restoreSettings(previous))
	}
	return resolvedPort, err
}

func configureLocked(ctx context.Context, control service.Controller, action string, targetPort int, next Config) (int, error) {
	old, err := Listeners()
	if err != nil {
		return 0, err
	}
	primary := old[0].Port
	if targetPort == 0 {
		targetPort = primary
	}
	used := func(port int) bool { return slices.ContainsFunc(old, func(l Listener) bool { return l.Port == port }) }
	if next.Port == 0 && action == "add" {
		next.Port, err = ChoosePort(ctx)
		if err != nil {
			return 0, err
		}
	}
	if action == "edit" && !used(targetPort) {
		return 0, fmt.Errorf("Snell listener on port %d was not found", targetPort)
	}
	if action == "add" || (action == "edit" && next.Port > 0 && next.Port != targetPort) {
		if used(next.Port) {
			return 0, fmt.Errorf("Snell already configures port %d", next.Port)
		}
		if err := CheckPort(ctx, next.Port); err != nil {
			return 0, err
		}
	}
	var changes []fileEdit
	var stop int
	resolvedPort := targetPort
	switch action {
	case "edit":
		if targetPort == primary {
			cfg, err := encodeConfig(mainConfig, next)
			if err != nil {
				return 0, err
			}
			changes = append(changes, fileEdit{mainConfig, cfg})
			if next.Port > 0 {
				resolvedPort = next.Port
			}
		} else {
			oldPath := extraPath(targetPort)
			cfg, err := encodeConfig(oldPath, next)
			if err != nil {
				return 0, err
			}
			if next.Port > 0 && next.Port != targetPort {
				stop = targetPort
				resolvedPort = next.Port
				changes = append(changes, fileEdit{extraPath(next.Port), cfg}, fileEdit{oldPath, nil})
			} else {
				changes = append(changes, fileEdit{oldPath, cfg})
			}
		}
	case "add":
		file := extraPath(next.Port)
		next.DNSServers = defaultValue(strings.TrimSpace(next.DNSServers), old[0].DNSServers)
		cfg, err := encodeConfig(file, next)
		if err != nil {
			return 0, err
		}
		resolvedPort = next.Port
		changes = append(changes, fileEdit{file, cfg})
	case "delete":
		if !used(next.Port) || len(old) == 1 {
			return 0, fmt.Errorf("cannot delete listener %d; uninstall Snell to remove its last port", next.Port)
		}
		stop = next.Port
		resolvedPort = next.Port
		if next.Port == primary {
			stop = old[1].Port
			raw, err := readRegular(extraPath(stop))
			if err != nil {
				return 0, err
			}
			raw, err = promoteConfig(raw, old[0].DNSServers, old[1].DNSServers)
			if err != nil {
				return 0, err
			}
			changes = append(changes, fileEdit{mainConfig, raw})
		}
		changes = append(changes, fileEdit{extraPath(stop), nil})
	default:
		return 0, fmt.Errorf("invalid Snell configuration action")
	}
	return resolvedPort, applyConfig(ctx, control, changes, stop)
}

type fileEdit struct {
	path string
	next []byte
}

func applyConfig(ctx context.Context, control service.Controller, changes []fileEdit, stop int) error {
	for _, path := range []string{configDir, extraDir} {
		if err := os.MkdirAll(path, 0o750); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			return fmt.Errorf("invalid Snell configuration directory")
		}
	}
	var before []fileEdit
	restore := func(cause error) error {
		for i := len(before) - 1; i >= 0; i-- {
			cause = errors.Join(cause, before[i].save())
		}
		recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		return errors.Join(cause, repairLocked(recover, control))
	}
	if control.Init != "none" && stop != 0 {
		unit := "snell-port@" + strconv.Itoa(stop)
		if control.Control(ctx, "is-enabled", unit) == nil || control.Control(ctx, "is-active", unit) == nil {
			if err := control.Control(ctx, "disable", unit); err != nil {
				return err
			}
		}
	}
	for _, change := range changes {
		raw, err := readRegular(change.path)
		if err != nil {
			return restore(err)
		}
		before = append(before, fileEdit{change.path, raw})
		if err := change.save(); err != nil {
			return restore(err)
		}
	}
	if err := repairLocked(ctx, control); err != nil {
		return restore(err)
	}
	return syncPorts(ctx)
}

func (e fileEdit) save() error {
	if e.next != nil {
		return config.WriteAtomic(e.path, e.next, 0o640)
	}
	if err := os.Remove(e.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readRegular(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 65536 {
		return nil, fmt.Errorf("invalid Snell configuration file")
	}
	return os.ReadFile(path)
}

func extraPath(port int) string {
	return filepath.Join(extraDir, strconv.Itoa(port)+".conf")
}

// CheckPort checks the host and service registry for a free Snell TCP port.
func CheckPort(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid Snell port")
	}
	registry := ports.Collect(ports.Discover(ctx, ""))
	if owner, busy := registry.CheckConflict(port, "tcp", ""); busy {
		return fmt.Errorf("port %d/tcp is owned by %s", port, owner)
	}
	busy, err := ports.ListeningOther(ctx, port, "tcp", "snell-server")
	if err != nil {
		return err
	}
	if busy {
		return fmt.Errorf("port %d/tcp is already listening", port)
	}
	return nil
}

// ChoosePort suggests an unused TCP port for a new Snell listener.
func ChoosePort(ctx context.Context) (int, error) {
	for range 50 {
		n, err := rand.Int(rand.Reader, big.NewInt(35001))
		if err != nil {
			return 0, err
		}
		port := 20000 + int(n.Int64())
		if err := CheckPort(ctx, port); err == nil {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no available Snell port was found")
}

func syncPorts(ctx context.Context) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	return err
}

// AdaptIPv6 updates wildcard listeners after the kernel changes address family.
func AdaptIPv6(ctx context.Context, control service.Controller, enabled bool) error {
	if _, err := os.Lstat(Binary); os.IsNotExist(err) {
		return nil
	}
	if _, err := os.Lstat(mainConfig); os.IsNotExist(err) {
		return nil
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	listeners, err := Listeners()
	if err != nil {
		return err
	}
	var changes []fileEdit
	active := false
	for _, listener := range listeners {
		path, unit := mainConfig, "snell"
		if !listener.Primary {
			path, unit = extraPath(listener.Port), "snell-port@"+strconv.Itoa(listener.Port)
		}
		raw, err := readRegular(path)
		if err != nil {
			return err
		}
		if listener.Mode == "unsafe-raw" || !IsWildcardListen(listener.Listen) {
			continue
		}
		address := fmt.Sprintf("0.0.0.0:%d", listener.Port)
		if enabled {
			address += fmt.Sprintf(",[::]:%d", listener.Port)
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			key, _, _ := strings.Cut(line, "=")
			if strings.TrimSpace(key) == "listen" {
				lines[i] = "listen = " + address
			}
		}
		if next := strings.Join(lines, "\n"); next != string(raw) {
			changes = append(changes, fileEdit{path, []byte(next)})
		}
		if control.Init != "none" && control.Control(ctx, "is-active", unit) == nil {
			active = true
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if !active {
		control.Init = "none"
	}
	if err := applyConfig(ctx, control, changes, 0); err != nil {
		return err
	}
	control.Report("Snell 的监听地址已按当前 IPv6 状态调整")
	return nil
}
