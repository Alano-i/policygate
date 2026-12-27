// Package fallbackspec defines the secret-free runtime specification shared by
// the renderer, panel publisher, and gateway fallback controller.
package fallbackspec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	SchemaVersion = 1

	DefaultIntervalSec         = 60
	MinIntervalSec             = 10
	MaxIntervalSec             = 3600
	DefaultTimeoutMs           = 5000
	MinTimeoutMs               = 500
	MaxTimeoutMs               = 30000
	DefaultMaxFailedTimes      = 3
	DefaultRecoverSuccessTimes = 2
	DefaultSwitchCooldownSec   = 30
	MinSwitchCooldownSec       = 1
	MaxSwitchCooldownSec       = 3600
	DefaultProbeURL            = "https://cp.cloudflare.com/generate_204"

	ManualOverrideRescue = "rescue"
	ManualOverrideStrict = "strict"
)

// Spec describes all fallback-managed selector groups for one sing-box config.
// It contains only public group/outbound tags and probe settings, never secrets.
type Spec struct {
	Version      int         `json:"version"`
	ConfigSHA256 string      `json:"config_sha256,omitempty"`
	Groups       []GroupSpec `json:"groups"`
}

// GroupSpec defines one priority-ordered fallback group.
type GroupSpec struct {
	Tag                 string   `json:"tag"`
	Kind                string   `json:"kind"` // "region" | "scene"
	Members             []string `json:"members"`
	URL                 string   `json:"url"`
	IntervalSec         int      `json:"interval_sec"`
	TimeoutMs           int      `json:"timeout_ms"`
	MaxFailedTimes      int      `json:"max_failed_times"`
	RecoverSuccessTimes int      `json:"recover_success_times"`
	SwitchCooldownSec   int      `json:"switch_cooldown_sec"`
	AutoFailback        bool     `json:"auto_failback"`
	ManualOverrideMode  string   `json:"manual_override_mode,omitempty"`
}

// ConfigDigest returns the lowercase hex SHA-256 digest of a sing-box config.
func ConfigDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Clone returns a deep copy of s.
func (s *Spec) Clone() *Spec {
	if s == nil {
		return nil
	}
	out := &Spec{
		Version:      s.Version,
		ConfigSHA256: s.ConfigSHA256,
		Groups:       make([]GroupSpec, len(s.Groups)),
	}
	for i, g := range s.Groups {
		g.Members = slices.Clone(g.Members)
		out.Groups[i] = g
	}
	return out
}

// BindConfig returns a deep copy of s bound to the SHA-256 of raw.
func (s *Spec) BindConfig(raw []byte) *Spec {
	if s == nil {
		return nil
	}
	cp := s.Clone()
	cp.ConfigSHA256 = ConfigDigest(raw)
	return cp
}

// Normalize fills default values and clamps fields into safe bounds.
func (s *Spec) Normalize() {
	if s == nil {
		return
	}
	if s.Version == 0 {
		s.Version = SchemaVersion
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		g.Tag = strings.TrimSpace(g.Tag)
		if g.Kind != "region" && g.Kind != "scene" {
			g.Kind = "region"
		}
		g.URL = strings.TrimSpace(g.URL)
		if g.URL == "" {
			g.URL = DefaultProbeURL
		}
		if g.IntervalSec <= 0 {
			g.IntervalSec = DefaultIntervalSec
		} else {
			g.IntervalSec = min(max(g.IntervalSec, MinIntervalSec), MaxIntervalSec)
		}
		if g.TimeoutMs <= 0 {
			g.TimeoutMs = DefaultTimeoutMs
		} else {
			g.TimeoutMs = min(max(g.TimeoutMs, MinTimeoutMs), MaxTimeoutMs)
		}
		if g.MaxFailedTimes <= 0 {
			g.MaxFailedTimes = DefaultMaxFailedTimes
		} else {
			g.MaxFailedTimes = min(g.MaxFailedTimes, 10)
		}
		if g.RecoverSuccessTimes <= 0 {
			g.RecoverSuccessTimes = DefaultRecoverSuccessTimes
		} else {
			g.RecoverSuccessTimes = min(g.RecoverSuccessTimes, 10)
		}
		if g.SwitchCooldownSec <= 0 {
			g.SwitchCooldownSec = DefaultSwitchCooldownSec
		} else {
			g.SwitchCooldownSec = min(max(g.SwitchCooldownSec, MinSwitchCooldownSec), MaxSwitchCooldownSec)
		}
		switch strings.ToLower(strings.TrimSpace(g.ManualOverrideMode)) {
		case ManualOverrideStrict:
			g.ManualOverrideMode = ManualOverrideStrict
		default:
			g.ManualOverrideMode = ManualOverrideRescue
		}
	}
}

// Validate checks structural invariants of s.
func (s *Spec) Validate() error {
	if s == nil {
		return nil
	}
	if s.Version != 0 && s.Version != SchemaVersion {
		return fmt.Errorf("unsupported fallback spec version %d", s.Version)
	}
	seen := make(map[string]bool, len(s.Groups))
	for i, g := range s.Groups {
		tag := strings.TrimSpace(g.Tag)
		if tag == "" {
			return fmt.Errorf("fallback group[%d] has empty tag", i)
		}
		if seen[tag] {
			return fmt.Errorf("duplicate fallback group tag %q", tag)
		}
		seen[tag] = true
		if len(g.Members) == 0 {
			return fmt.Errorf("fallback group %q has no members", tag)
		}
		if g.ManualOverrideMode != "" && g.ManualOverrideMode != ManualOverrideRescue && g.ManualOverrideMode != ManualOverrideStrict {
			return fmt.Errorf("fallback group %q has invalid manual_override_mode %q", tag, g.ManualOverrideMode)
		}
	}
	if _, err := s.TopologicalOrder(); err != nil {
		return err
	}
	return nil
}

// TopologicalOrder returns group indices ordered so that referenced child
// fallback groups are evaluated before parent fallback groups.
func (s *Spec) TopologicalOrder() ([]int, error) {
	if s == nil || len(s.Groups) == 0 {
		return nil, nil
	}
	idxByTag := make(map[string]int, len(s.Groups))
	for i, g := range s.Groups {
		idxByTag[g.Tag] = i
	}
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make([]int, len(s.Groups))
	order := make([]int, 0, len(s.Groups))
	var visit func(int) error
	visit = func(i int) error {
		switch state[i] {
		case visiting:
			return errors.New("cycle detected in fallback groups")
		case visited:
			return nil
		}
		state[i] = visiting
		for _, member := range s.Groups[i].Members {
			if childIdx, ok := idxByTag[member]; ok {
				if err := visit(childIdx); err != nil {
					return err
				}
			}
		}
		state[i] = visited
		order = append(order, i)
		return nil
	}
	for i := range s.Groups {
		if err := visit(i); err != nil {
			return nil, err
		}
	}
	return order, nil
}
