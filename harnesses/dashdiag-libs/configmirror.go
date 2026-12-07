// Package dashdiaglibsfuzz mirrors github.com/keyorixhq/dashdiag's
// internal/config/config.go (dashdiag @ 4c532ca6, main, clean) — NOT an
// import. config.Load lives in an internal/ package, and Go's internal-
// visibility rule forbids importing it from any module whose import path
// isn't rooted at github.com/keyorixhq/dashdiag; this harness is its own
// module (dashdiaglibsfuzz), so importing it directly is not possible. This
// is the same mirror-not-import constraint every other dashdiag/keyorix
// internal-package harness in this fuzz-corpus campaign already works
// around (see harnesses/libs/fuzzguard.go's doc comment for the precedent).
//
// Threat model established before writing this harness (see cmd/root.go,
// cmd/fleet.go, internal/collectors/services.go in dashdiag):
//   - There is NO --config flag anywhere in dashdiag's cobra command tree.
//     config.Load's cfgFile parameter is a general-purpose argument on the
//     exported function, but its ONLY real call site — internal/collectors/
//     services.go:25 — always calls config.Load(""). The "explicit path"
//     branch of Load (cfgFile != "") is therefore dead code in the shipped
//     binary today.
//   - `dsd fleet` (multi-host SSH orchestration, cmd/fleet.go) never
//     transmits a config file between machines. --bin scp's a dsd BINARY to
//     each remote host (fleet.go:255, scp(...)); the remote `dsd health
//     --json` it then runs loads that host's OWN local $HOME/.dsd.yaml, per
//     the same config.Load("") call — nothing about the config file crosses
//     a host boundary.
//   - So config content, in the actual product, is trusted-local-file input
//     only: $HOME/.dsd.yaml, resolved via os.UserHomeDir() on the same
//     machine that then parses it. There's no attacker-influenced path and
//     no cross-machine config transport. The one privilege-boundary case
//     that DOES exist — root trusting an unprivileged $HOME preserved by
//     `sudo -E` — is handled by implicitConfigSafe/fileOwner below, which
//     this mirror reproduces exactly; it's a content-independent ownership/
//     symlink gate, not something a YAML-content fuzz target exercises.
//   - Conclusion: this is a genuinely low-stakes target. A confirmed finding
//     here would be "malformed local config can hang/crash dsd" (a
//     self-inflicted local DoS a user could only point at their own
//     process), not a remote or privilege-escalation bug. Framed and
//     reported as such regardless of outcome.
//
// Scope of the mirror: because the only real call is Load(""), this file
// reproduces exactly the IMPLICIT-$HOME-lookup branch of Load — the
// implicitConfigSafe symlink/perm/size gate, the root-vs-file-owner check,
// viper's defaults, ReadInConfig, Unmarshal, and Config.Validate. That is
// the complete content-parsing surface a real dsd process exercises when it
// finds a $HOME/.dsd.yaml. Home-directory RESOLUTION (os.UserHomeDir) is
// deliberately NOT mirrored — it's OS/env plumbing, not content parsing, and
// mirroring it would require mutating $HOME process-wide per fuzz iteration,
// which is unsafe to do from parallel fuzz workers. mirrorLoad below takes
// the candidate file's already-resolved path directly, exactly as if
// os.UserHomeDir() had already run.
package dashdiaglibsfuzz

import (
	"errors"
	"fmt"
	"math"
	"os"
	"syscall"

	"github.com/spf13/viper"
)

type Config struct {
	Thresholds ThresholdConfig `yaml:"thresholds" mapstructure:"thresholds"`
	Logs       LogsConfig      `yaml:"logs"       mapstructure:"logs"`
	Security   SecurityConfig  `yaml:"security"   mapstructure:"security"`
	Services   []ServiceConfig `yaml:"services"   mapstructure:"services"`
}

type ThresholdConfig struct {
	DiskWarnPct           float64 `yaml:"disk_warn_pct"            mapstructure:"disk_warn_pct"`
	DiskCritPct           float64 `yaml:"disk_crit_pct"            mapstructure:"disk_crit_pct"`
	RAMWarnPct            float64 `yaml:"ram_warn_pct"             mapstructure:"ram_warn_pct"`
	RAMCritPct            float64 `yaml:"ram_crit_pct"             mapstructure:"ram_crit_pct"`
	CPULoadWarnMultiplier float64 `yaml:"cpu_load_warn_multiplier" mapstructure:"cpu_load_warn_multiplier"`
	CPULoadCritMultiplier float64 `yaml:"cpu_load_crit_multiplier" mapstructure:"cpu_load_crit_multiplier"`
	IOUtilWarnPct         float64 `yaml:"io_util_warn_pct"         mapstructure:"io_util_warn_pct"`
	IOUtilCritPct         float64 `yaml:"io_util_crit_pct"         mapstructure:"io_util_crit_pct"`
	IOAwaitWarnMs         float64 `yaml:"io_await_warn_ms"         mapstructure:"io_await_warn_ms"`
	IOAwaitCritMs         float64 `yaml:"io_await_crit_ms"         mapstructure:"io_await_crit_ms"`
	SwapWarnPct           float64 `yaml:"swap_warn_pct"            mapstructure:"swap_warn_pct"`
	SwapCritPct           float64 `yaml:"swap_crit_pct"            mapstructure:"swap_crit_pct"`
	NTPWarnMs             float64 `yaml:"ntp_warn_ms"              mapstructure:"ntp_warn_ms"`
	NTPCritMs             float64 `yaml:"ntp_crit_ms"              mapstructure:"ntp_crit_ms"`
	FDWarnPct             float64 `yaml:"fd_warn_pct"              mapstructure:"fd_warn_pct"`
	FDCritPct             float64 `yaml:"fd_crit_pct"              mapstructure:"fd_crit_pct"`
}

type LogsConfig struct {
	SinceMinutes int `yaml:"since_minutes" mapstructure:"since_minutes"`
}

type SecurityConfig struct {
	AllowedPorts       []int `yaml:"allowed_ports"         mapstructure:"allowed_ports"`
	SSHFailedLoginWarn int   `yaml:"ssh_failed_login_warn" mapstructure:"ssh_failed_login_warn"`
	SSHFailedLoginCrit int   `yaml:"ssh_failed_login_crit" mapstructure:"ssh_failed_login_crit"`
}

type ServiceConfig struct {
	Name     string `yaml:"name"     mapstructure:"name"`
	Host     string `yaml:"host"     mapstructure:"host"`
	Port     int    `yaml:"port"     mapstructure:"port"`
	Protocol string `yaml:"protocol" mapstructure:"protocol"`
}

var defaults = Config{
	Thresholds: ThresholdConfig{
		DiskWarnPct:           80.0,
		DiskCritPct:           90.0,
		RAMWarnPct:            80.0,
		RAMCritPct:            95.0,
		CPULoadWarnMultiplier: 0.7,
		CPULoadCritMultiplier: 0.9,
		IOUtilWarnPct:         60.0,
		IOUtilCritPct:         85.0,
		IOAwaitWarnMs:         2.0,
		IOAwaitCritMs:         10.0,
		SwapWarnPct:           20.0,
		SwapCritPct:           60.0,
		NTPWarnMs:             100.0,
		NTPCritMs:             500.0,
		FDWarnPct:             80.0,
		FDCritPct:             90.0,
	},
	Logs: LogsConfig{SinceMinutes: 60},
	Security: SecurityConfig{
		AllowedPorts:       []int{22, 80, 443, 8080, 8443, 5432, 3306, 6379},
		SSHFailedLoginWarn: 20,
		SSHFailedLoginCrit: 50,
	},
}

var geteuid = os.Geteuid

var fileOwner = defaultFileOwner

func defaultFileOwner(path string) (uid int, ok bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, statOK := fi.Sys().(*syscall.Stat_t)
	if !statOK {
		return 0, false
	}
	return int(st.Uid), true
}

const maxImplicitConfigBytes = 1 << 20 // 1 MiB

func implicitConfigSafe(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return true, nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, nil
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return false, nil
	}
	if fi.Size() > maxImplicitConfigBytes {
		return false, fmt.Errorf("implicit config %s exceeds maximum size of %d bytes", path, maxImplicitConfigBytes)
	}
	return true, nil
}

// mirrorLoad reproduces config.Load's body from the point cfgFile is already
// a concrete path (i.e. as if cfgFile == "" and os.UserHomeDir() had already
// resolved to homePath's parent) through Unmarshal+Validate. cfgFile is the
// candidate file's path (typically <tempdir>/.dsd.yaml).
func mirrorLoad(cfgFile string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(cfgFile)

	if safe, sizeErr := implicitConfigSafe(cfgFile); !safe {
		cfg := defaults
		return &cfg, sizeErr
	}

	if geteuid() == 0 {
		if uid, ok := fileOwner(cfgFile); ok && uid != 0 {
			cfg := defaults
			return &cfg, nil
		}
	}

	v.SetDefault("thresholds.disk_warn_pct", defaults.Thresholds.DiskWarnPct)
	v.SetDefault("thresholds.disk_crit_pct", defaults.Thresholds.DiskCritPct)
	v.SetDefault("thresholds.ram_warn_pct", defaults.Thresholds.RAMWarnPct)
	v.SetDefault("thresholds.ram_crit_pct", defaults.Thresholds.RAMCritPct)
	v.SetDefault("thresholds.cpu_load_warn_multiplier", defaults.Thresholds.CPULoadWarnMultiplier)
	v.SetDefault("thresholds.cpu_load_crit_multiplier", defaults.Thresholds.CPULoadCritMultiplier)
	v.SetDefault("thresholds.io_util_warn_pct", defaults.Thresholds.IOUtilWarnPct)
	v.SetDefault("thresholds.io_util_crit_pct", defaults.Thresholds.IOUtilCritPct)
	v.SetDefault("thresholds.io_await_warn_ms", defaults.Thresholds.IOAwaitWarnMs)
	v.SetDefault("thresholds.io_await_crit_ms", defaults.Thresholds.IOAwaitCritMs)
	v.SetDefault("thresholds.swap_warn_pct", defaults.Thresholds.SwapWarnPct)
	v.SetDefault("thresholds.swap_crit_pct", defaults.Thresholds.SwapCritPct)
	v.SetDefault("thresholds.ntp_warn_ms", defaults.Thresholds.NTPWarnMs)
	v.SetDefault("thresholds.ntp_crit_ms", defaults.Thresholds.NTPCritMs)
	v.SetDefault("thresholds.fd_warn_pct", defaults.Thresholds.FDWarnPct)
	v.SetDefault("thresholds.fd_crit_pct", defaults.Thresholds.FDCritPct)
	v.SetDefault("logs.since_minutes", defaults.Logs.SinceMinutes)

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if errors.As(err, &notFound) || os.IsNotExist(err) {
			cfg := defaults
			return &cfg, nil
		}
		cfg := defaults
		return &cfg, fmt.Errorf("reading config %s: %w", v.ConfigFileUsed(), err)
	}
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &cfg, nil
}

func (c Config) Validate() error {
	if err := c.Thresholds.validate(); err != nil {
		return fmt.Errorf("thresholds: %w", err)
	}
	if err := c.Security.validate(); err != nil {
		return fmt.Errorf("security: %w", err)
	}
	for i, s := range c.Services {
		if err := s.validate(); err != nil {
			return fmt.Errorf("services[%d]: %w", i, err)
		}
	}
	return nil
}

func (t ThresholdConfig) validate() error {
	fields := []struct {
		name string
		v    float64
	}{
		{"disk_warn_pct", t.DiskWarnPct}, {"disk_crit_pct", t.DiskCritPct},
		{"ram_warn_pct", t.RAMWarnPct}, {"ram_crit_pct", t.RAMCritPct},
		{"cpu_load_warn_multiplier", t.CPULoadWarnMultiplier}, {"cpu_load_crit_multiplier", t.CPULoadCritMultiplier},
		{"io_util_warn_pct", t.IOUtilWarnPct}, {"io_util_crit_pct", t.IOUtilCritPct},
		{"io_await_warn_ms", t.IOAwaitWarnMs}, {"io_await_crit_ms", t.IOAwaitCritMs},
		{"swap_warn_pct", t.SwapWarnPct}, {"swap_crit_pct", t.SwapCritPct},
		{"ntp_warn_ms", t.NTPWarnMs}, {"ntp_crit_ms", t.NTPCritMs},
		{"fd_warn_pct", t.FDWarnPct}, {"fd_crit_pct", t.FDCritPct},
	}
	for _, f := range fields {
		if math.IsNaN(f.v) || math.IsInf(f.v, 0) {
			return fmt.Errorf("%s: must be a finite number, got %v", f.name, f.v)
		}
		if f.v < 0 {
			return fmt.Errorf("%s: must be >= 0, got %v", f.name, f.v)
		}
	}
	return nil
}

func (s SecurityConfig) validate() error {
	if s.SSHFailedLoginWarn < 0 {
		return fmt.Errorf("ssh_failed_login_warn: must be >= 0, got %d", s.SSHFailedLoginWarn)
	}
	if s.SSHFailedLoginCrit < 0 {
		return fmt.Errorf("ssh_failed_login_crit: must be >= 0, got %d", s.SSHFailedLoginCrit)
	}
	for _, p := range s.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("allowed_ports: %d out of range 1-65535", p)
		}
	}
	return nil
}

func (s ServiceConfig) validate() error {
	if s.Name == "" {
		return fmt.Errorf("name is required")
	}
	if s.Host == "" {
		return fmt.Errorf("host is required (service %q)", s.Name)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("port %d out of range 1-65535 (service %q)", s.Port, s.Name)
	}
	switch s.Protocol {
	case "tcp", "http", "https":
	default:
		return fmt.Errorf("protocol %q invalid, must be one of tcp/http/https (service %q)", s.Protocol, s.Name)
	}
	return nil
}
