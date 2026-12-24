// Package ipvsbackend prepares a host to be an IPVS direct-routing real
// server: the zone VIP on loopback and ARP answers suppressed for it, so the
// director can hand it packets addressed to the VIP while only the director
// answers ARP for that address.
//
// An IPv6 VIP goes on loopback too, as a /128 without duplicate address
// detection. It needs no sysctl: Linux answers a neighbour solicitation only
// for addresses on the interface it arrived on, so a VIP on lo is never
// announced on the LAN.
package ipvsbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

const (
	// SysctlPath persists the ARP settings across reboots.
	SysctlPath = "/etc/sysctl.d/90-adguard-admin-ipvs.conf"
	// ProcRoot is where the live sysctl values are read from (tests override it).
	ProcRoot = "/proc"
)

var sysctls = []string{
	"net.ipv4.conf.all.arp_ignore", "net.ipv4.conf.all.arp_announce",
	"net.ipv4.conf.lo.arp_ignore", "net.ipv4.conf.lo.arp_announce",
}

func wanted(enabled bool) map[string]string {
	if !enabled {
		return map[string]string{sysctls[0]: "0", sysctls[1]: "0", sysctls[2]: "0", sysctls[3]: "0"}
	}
	return map[string]string{sysctls[0]: "1", sysctls[1]: "2", sysctls[2]: "1", sysctls[3]: "2"}
}

// Spec is the desired state.
type Spec struct {
	Enabled bool   `json:"enabled"`
	VIP     string `json:"vip"`
	VIP6    string `json:"vip6,omitempty"`
}

// Role implements roles.Role.
type Role struct {
	Host       services.Host
	SysctlPath string
	ProcRoot   string
}

// New builds a role with production defaults.
func New(h services.Host) *Role {
	return &Role{Host: h, SysctlPath: SysctlPath, ProcRoot: ProcRoot}
}

func (r *Role) Name() string { return "ipvs_backend" }

// Decode validates a spec.
func (r *Role) Decode(raw []byte) (any, error) {
	var in struct {
		Enabled *bool  `json:"enabled"`
		VIP     string `json:"vip"`
		VIP6    string `json:"vip6"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid ipvs_backend spec: %w", err)
	}
	s := &Spec{Enabled: true}
	if in.Enabled != nil {
		s.Enabled = *in.Enabled
	}
	ip := net.ParseIP(in.VIP)
	if ip == nil {
		if !s.Enabled && in.VIP == "" {
			return s, nil
		}
		return nil, fmt.Errorf("vip %q must be an IP address without prefix", in.VIP)
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return nil, errors.New("vip must be a unicast address")
	}
	s.VIP = ip.String()
	if in.VIP6 != "" {
		ip6 := net.ParseIP(in.VIP6)
		if ip6 == nil || ip6.To4() != nil {
			return nil, fmt.Errorf("vip6 %q must be an IPv6 address without prefix", in.VIP6)
		}
		if ip6.IsUnspecified() || ip6.IsLoopback() || ip6.IsMulticast() || ip6.IsLinkLocalUnicast() {
			return nil, errors.New("vip6 must be a global or unique-local unicast address")
		}
		s.VIP6 = ip6.String()
	}
	return s, nil
}

func cidrOf(vip string) string {
	if strings.Contains(vip, ":") {
		return vip + "/128"
	}
	return vip + "/32"
}

func (s *Spec) cidr() string { return cidrOf(s.VIP) }

// vips lists the loopback addresses this spec is about.
func (s *Spec) vips() []string {
	out := []string{}
	for _, v := range []string{s.VIP, s.VIP6} {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// addArgs is the `ip addr add` for one VIP. nodad: the address is ours by
// design on every backend, and DAD would only hold it tentative for a while.
func addArgs(vip string) []string {
	if strings.Contains(vip, ":") {
		return []string{"-6", "addr", "add", cidrOf(vip), "dev", "lo", "nodad"}
	}
	return []string{"addr", "add", cidrOf(vip), "dev", "lo"}
}

// vipOnLoopback asks `ip` whether the spec's IPv4 VIP is assigned to lo.
func (r *Role) vipOnLoopback(ctx context.Context, s *Spec) (bool, error) {
	return r.onLoopback(ctx, s.VIP)
}

// onLoopback asks `ip` whether vip is assigned to lo.
func (r *Role) onLoopback(ctx context.Context, vip string) (bool, error) {
	out, _, err := r.Host.R.Run(ctx, "ip", "-o", "addr", "show", "dev", "lo")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if (f == "inet" || f == "inet6") && i+1 < len(fields) {
				if ip, _, err := net.ParseCIDR(fields[i+1]); err == nil && ip.String() == vip {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func sysctlArgs(values map[string]string) []string {
	args := []string{"-w"}
	for _, k := range sysctls {
		args = append(args, k+"="+values[k])
	}
	return args
}

// Converge adds or removes the loopback VIP and the ARP sysctls.
func (r *Role) Converge(ctx context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	if !s.Enabled {
		r.dropStale(ctx, nil)
		for _, vip := range s.vips() {
			if present, err := r.onLoopback(ctx, vip); err == nil && present {
				_, _, _ = r.Host.R.Run(ctx, "ip", "addr", "del", cidrOf(vip), "dev", "lo")
			}
		}
		if err := os.Remove(r.SysctlPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return roles.Outcome{}, err
		}
		_, _, _ = r.Host.R.Run(ctx, "sysctl", sysctlArgs(wanted(false))...)
		return roles.Outcome{Enabled: false}, nil
	}
	r.dropStale(ctx, s.vips())
	for _, vip := range s.vips() {
		present, err := r.onLoopback(ctx, vip)
		if err != nil {
			return roles.Outcome{}, err
		}
		if !present {
			report("installing", "adding "+cidrOf(vip)+" to lo")
			if _, _, err := r.Host.R.Run(ctx, "ip", addArgs(vip)...); err != nil {
				return roles.Outcome{}, err
			}
		}
	}
	var b strings.Builder
	b.WriteString("# generated by adguard-admin-agent: IPVS direct-routing backend\n")
	fmt.Fprintf(&b, "%s%s\n", vipsMarker, strings.Join(s.vips(), " "))
	for _, k := range sysctls {
		fmt.Fprintf(&b, "%s = %s\n", k, wanted(true)[k])
	}
	if err := config.WriteFileAtomic(r.SysctlPath, []byte(b.String()), 0o644); err != nil {
		return roles.Outcome{}, err
	}
	if _, _, err := r.Host.R.Run(ctx, "sysctl", sysctlArgs(wanted(true))...); err != nil {
		return roles.Outcome{}, err
	}
	return roles.Outcome{Enabled: true}, nil
}

// vipsMarker records, in the sysctl file this role owns, which loopback VIPs
// it added, so a VIP removed from the zone (or changed) is taken off lo
// rather than left behind.
const vipsMarker = "# loopback vips: "

func (r *Role) appliedVIPs() []string {
	raw, err := os.ReadFile(r.SysctlPath)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, vipsMarker); ok {
			return strings.Fields(rest)
		}
	}
	return nil
}

// dropStale removes previously added VIPs that are no longer wanted.
func (r *Role) dropStale(ctx context.Context, want []string) {
	keep := map[string]bool{}
	for _, v := range want {
		keep[v] = true
	}
	for _, old := range r.appliedVIPs() {
		ip := net.ParseIP(old)
		if ip == nil || keep[ip.String()] {
			continue
		}
		if present, err := r.onLoopback(ctx, ip.String()); err == nil && present {
			_, _, _ = r.Host.R.Run(ctx, "ip", "addr", "del", cidrOf(ip.String()), "dev", "lo")
		}
	}
}

// sysctlsOK reads the live values straight from /proc.
func (r *Role) sysctlsOK(enabled bool) bool {
	want := wanted(enabled)
	for _, k := range sysctls {
		path := filepath.Join(r.ProcRoot, "sys", strings.ReplaceAll(k, ".", "/"))
		raw, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(raw)) != want[k] {
			return false
		}
	}
	return true
}

// Status renders the status body, re-checking the host on every call.
func (r *Role) Status(ctx context.Context, spec any, c roles.Common) (any, error) {
	out := map[string]any{
		"state": c.State, "desired_hash": c.DesiredHash, "applied_hash": c.AppliedHash,
		"message": c.Message, "last_change": c.LastChange,
		"vip_present": false, "sysctls_ok": false,
	}
	s, ok := spec.(*Spec)
	if !ok || s == nil {
		return out, nil
	}
	if s.VIP != "" {
		present, err := r.vipOnLoopback(ctx, s)
		if err == nil {
			out["vip_present"] = present
		}
	}
	if s.VIP6 != "" {
		out["vip6_present"] = false
		if present, err := r.onLoopback(ctx, s.VIP6); err == nil {
			out["vip6_present"] = present
		}
	}
	out["sysctls_ok"] = r.sysctlsOK(s.Enabled)
	return out, nil
}
