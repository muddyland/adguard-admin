package ipvsbackend

import (
	"context"
	"os"
	"strings"
	"testing"

	"adguard-admin/agent/internal/roles"
)

const loWithBoth = loWith + `1: lo    inet6 fd00::53/128 scope global nodad \       valid_lft forever preferred_lft forever
`

func TestDecodeVIP6(t *testing.T) {
	r, _ := newRole(t, loWithout)
	for _, bad := range []string{
		`{"vip":"10.0.0.53","vip6":"10.0.0.54"}`, `{"vip":"10.0.0.53","vip6":"fd00::53/64"}`,
		`{"vip":"10.0.0.53","vip6":"fe80::1"}`, `{"vip":"10.0.0.53","vip6":"::1"}`,
	} {
		if _, err := r.Decode([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	spec, err := r.Decode([]byte(`{"vip":"10.0.0.53","vip6":"FD00:0::53"}`))
	if err != nil || spec.(*Spec).VIP6 != "fd00::53" {
		t.Fatalf("%v %+v", err, spec)
	}
}

func TestConvergeAddsVIP6WithoutDAD(t *testing.T) {
	r, fake := newRole(t, loWithout)
	spec, _ := r.Decode([]byte(`{"enabled":true,"vip":"10.0.0.53","vip6":"fd00::53"}`))
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	all := joined(fake)
	for _, want := range []string{"ip addr add 10.0.0.53/32 dev lo", "ip -6 addr add fd00::53/128 dev lo nodad"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	raw, _ := os.ReadFile(r.SysctlPath)
	if !strings.Contains(string(raw), vipsMarker+"10.0.0.53 fd00::53\n") {
		t.Fatalf("sysctl file does not record the VIPs:\n%s", raw)
	}
	st, _ := r.Status(context.Background(), spec, roles.Common{State: "ready"})
	if st.(map[string]any)["vip6_present"] != false {
		t.Fatal("vip6_present should be reported (false on this fake)")
	}
}

func TestConvergeDropsRemovedVIP6(t *testing.T) {
	r, fake := newRole(t, loWithBoth)
	_ = os.WriteFile(r.SysctlPath, []byte(vipsMarker+"10.0.0.53 fd00::53\n"), 0o644)
	spec, _ := r.Decode([]byte(`{"enabled":true,"vip":"10.0.0.53"}`))
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	all := joined(fake)
	if !strings.Contains(all, "ip addr del fd00::53/128 dev lo") {
		t.Fatalf("removed IPv6 VIP left on lo:\n%s", all)
	}
	if strings.Contains(all, "ip addr del 10.0.0.53/32") {
		t.Fatalf("kept IPv4 VIP removed:\n%s", all)
	}
}

func TestConvergeDisabledRemovesBoth(t *testing.T) {
	r, fake := newRole(t, loWithBoth)
	_ = os.WriteFile(r.SysctlPath, []byte(vipsMarker+"10.0.0.53 fd00::53\n"), 0o644)
	spec, _ := r.Decode([]byte(`{"enabled":false,"vip":""}`))
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	all := joined(fake)
	for _, want := range []string{"ip addr del 10.0.0.53/32 dev lo", "ip addr del fd00::53/128 dev lo"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
}
