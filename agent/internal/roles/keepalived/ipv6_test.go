package keepalived

import (
	"context"
	"net"
	"strings"
	"testing"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/services"
)

const dualSpecJSON = `{"enabled":true,"vip":"10.0.0.53/24","router_id":53,"priority":150,
  "auth_pass":"8charsMx","peers":["10.0.0.12"],"src_ip":"10.0.0.11","check_dns":"127.0.0.1:53",
  "v6":{"vip":"fd00::53/64","router_id":63,"peers":["fd00:0:0:0::12"],"src_ip":"fd00::11","check_dns":"[::1]:53"}}`

func TestRenderDualStack(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	spec, err := r.Decode([]byte(dualSpecJSON))
	if err != nil {
		t.Fatal(err)
	}
	conf := Render(spec.(*Spec), "eth0")
	want6 := `vrrp_instance adguard_admin6_63 {
  state BACKUP
  version 3
  interface eth0
  virtual_router_id 63
  priority 150
  advert_int 1
  unicast_src_ip fd00::11
  unicast_peer {
    fd00::12
  }
  virtual_ipaddress {
    fd00::53/64
  }
  track_script {
    chk_dns6
  }
}
`
	for _, want := range []string{
		`vrrp_script chk_dns {` + "\n" + `  script "/usr/local/bin/adguard-admin-agent probe-dns 127.0.0.1:53"`,
		`vrrp_script chk_dns6 {` + "\n" + `  script "/usr/local/bin/adguard-admin-agent probe-dns [::1]:53"`,
		"vrrp_instance adguard_admin_53 {", "auth_pass 8charsMx", "unicast_src_ip 10.0.0.11",
		"track_script {\n    chk_dns\n  }",
		want6,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q\n%s", want, conf)
		}
	}
	// VRRPv3 has no authentication: only the IPv4 instance carries it.
	if strings.Count(conf, "authentication {") != 1 {
		t.Errorf("expected exactly one authentication block\n%s", conf)
	}
	if strings.Contains(conf, "vrrp_sync_group") {
		t.Error("the two families must fail over independently")
	}
}

func TestDecodeV6Rejects(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	base := `"vip":"10.0.0.53/24","router_id":53,"auth_pass":"pw","src_ip":"10.0.0.11"`
	for label, v6 := range map[string]string{
		"v4 vip":     `{"vip":"10.0.0.54/24","router_id":1,"src_ip":"fd00::11"}`,
		"no prefix":  `{"vip":"fd00::53","router_id":1,"src_ip":"fd00::11"}`,
		"link-local": `{"vip":"fe80::53/64","router_id":1,"src_ip":"fd00::11"}`,
		"router id":  `{"vip":"fd00::53/64","router_id":0,"src_ip":"fd00::11"}`,
		"v4 src":     `{"vip":"fd00::53/64","router_id":1,"src_ip":"10.0.0.11"}`,
		"v4 peer":    `{"vip":"fd00::53/64","router_id":1,"src_ip":"fd00::11","peers":["10.0.0.12"]}`,
		"bad check":  `{"vip":"fd00::53/64","router_id":1,"src_ip":"fd00::11","check_dns":"::1"}`,
	} {
		if _, err := r.Decode([]byte(`{` + base + `,"v6":` + v6 + `}`)); err == nil {
			t.Errorf("%s: expected rejection", label)
		}
	}
	// An IPv6 VIP rides alongside an IPv4 one, not instead of it.
	if _, err := r.Decode([]byte(`{"vip":"fd00::54/64","router_id":53,"auth_pass":"pw","src_ip":"fd00::11",
	  "v6":{"vip":"fd00::53/64","router_id":1,"src_ip":"fd00::11"}}`)); err == nil {
		t.Error("v6 without an IPv4 vip accepted")
	}
	// Defaults: the v6 check probes the local resolver over IPv6.
	spec, err := r.Decode([]byte(`{` + base + `,"v6":{"vip":"fd00::53/64","router_id":53,"src_ip":"fd00::11"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.(*Spec).V6.CheckDNS; got != "[::1]:53" {
		t.Fatalf("default v6 check_dns %q", got)
	}
}

const dualIPVSSpecJSON = `{"enabled":true,"vip":"10.0.0.53/24","router_id":53,"priority":150,
  "auth_pass":"8charsMx","peers":["10.0.0.12"],"src_ip":"10.0.0.11","check_dns":"",
  "v6":{"vip":"fd00::53/64","router_id":53,"peers":["fd00::12"],"src_ip":"fd00::11","check_dns":""},
  "ipvs":{"enabled":true,"vip":"10.0.0.53","vip6":"fd00::53","ports":[53],"protocols":["udp"],"algo":"wlc",
          "backends":[{"name":"dns-a-1","address":"10.0.0.11","address6":"fd00::11","port":53,"weight":1},
                      {"name":"dns-b-2","address":"10.0.0.12","address6":"fd00::12","port":53,"weight":2},
                      {"name":"dns-c-3","address":"10.0.0.13","port":53,"weight":1}],
          "check":{"interval_s":2,"timeout_s":2,"retry":2}}}`

func TestRenderIPVSDualStack(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	spec, err := r.Decode([]byte(dualIPVSSpecJSON))
	if err != nil {
		t.Fatal(err)
	}
	conf := Render(spec.(*Spec), "eth0")
	i6 := strings.Index(conf, "virtual_server fd00::53 53 {")
	if i6 < 0 {
		t.Fatalf("no IPv6 virtual server\n%s", conf)
	}
	v4, v6 := conf[:i6], conf[i6:]
	for _, want := range []string{"real_server 10.0.0.11 53", "real_server 10.0.0.13 53", "probe-dns 10.0.0.12:53"} {
		if !strings.Contains(v4, want) {
			t.Errorf("IPv4 services lack %q", want)
		}
	}
	for _, want := range []string{"real_server fd00::11 53", "real_server fd00::12 53", `probe-dns [fd00::12]:53"`} {
		if !strings.Contains(v6, want) {
			t.Errorf("IPv6 services lack %q\n%s", want, v6)
		}
	}
	// A backend without an IPv6 address is only behind the IPv4 VIP.
	if strings.Contains(v6, "10.0.0.13") || strings.Count(v6, "real_server") != 2 {
		t.Errorf("IPv6 services carry the wrong backends\n%s", v6)
	}
	// The sync daemon still follows the IPv4 instance.
	if !strings.Contains(conf, "lvs_sync_daemon eth0 adguard_admin_53 id 53") {
		t.Error("sync daemon line missing")
	}
}

func TestIPVSDecodeV6Rejects(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	head := `{"enabled":true,"vip":"10.0.0.53/24","router_id":53,"auth_pass":"pw","src_ip":"10.0.0.11","check_dns":""`
	v6 := `,"v6":{"vip":"fd00::53/64","router_id":53,"src_ip":"fd00::11"}`
	for label, raw := range map[string]string{
		"vip6 without v6":   head + `,"ipvs":{"vip":"10.0.0.53","vip6":"fd00::53"}}`,
		"vip6 mismatch":     head + v6 + `,"ipvs":{"vip":"10.0.0.53","vip6":"fd00::54"}}`,
		"v4 address6":       head + v6 + `,"ipvs":{"vip":"10.0.0.53","vip6":"fd00::53","backends":[{"name":"a","address":"10.0.0.11","address6":"10.0.0.12","port":53,"weight":1}]}}`,
		"hostname address6": head + v6 + `,"ipvs":{"vip":"10.0.0.53","vip6":"fd00::53","backends":[{"name":"a","address":"10.0.0.11","address6":"dns-a","port":53,"weight":1}]}}`,
	} {
		if _, err := r.Decode([]byte(raw)); err == nil {
			t.Errorf("%s: expected rejection", label)
		}
	}
}

const dualPlainListing = `IP Virtual Server version 1.2.1 (size=4096)
Prot LocalAddress:Port Scheduler Flags
  -> RemoteAddress:Port           Forward Weight ActiveConn InActConn
UDP  10.0.0.53:53 wlc
  -> 10.0.0.11:53                 Route   1      0          12
  -> 10.0.0.12:53                 Route   2      0          3
  -> 10.0.0.13:53                 Route   1      0          1
UDP  [fd00:0:0:0::53]:53 wlc
  -> [fd00::11]:53                Route   1      0          5
  -> [fd00::12]:53                Route   0      0          0
`
const dualStatsListing = `IP Virtual Server version 1.2.1 (size=4096)
Prot LocalAddress:Port               Conns   InPkts  OutPkts  InBytes OutBytes
  -> RemoteAddress:Port
UDP  10.0.0.53:53                      1000     1000        0    80000        0
  -> 10.0.0.11:53                       600      600        0    48000        0
  -> 10.0.0.12:53                       300      300        0    24000        0
  -> 10.0.0.13:53                       100      100        0     8000        0
UDP  [fd00::53]:53                      50       50        0     5000        0
  -> [fd00::11]:53                       50       50        0     5000        0
  -> [fd00::12]:53                        0        0        0        0        0
`

func TestIPVSStatusDualStack(t *testing.T) {
	fake := &execx.Fake{Handler: func(name string, args []string) execx.Result {
		if name != "ipvsadm" {
			return execx.Result{}
		}
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "--stats"):
			return execx.Result{Stdout: dualStatsListing}
		case joined == "-Ln":
			return execx.Result{Stdout: dualPlainListing}
		}
		return execx.Result{}
	}}
	r := NewWithDirs(services.Host{R: fake}, config.Dirs{State: t.TempDir()})
	spec, err := r.Decode([]byte(dualIPVSSpecJSON))
	if err != nil {
		t.Fatal(err)
	}
	st := r.ipvsStatus(context.Background(), spec.(*Spec).IPVS)
	if st["services"] != 1 || st["services6"] != 1 || st["present6"] != true {
		t.Fatalf("status %v", st)
	}
	bs := st["backends"].([]any)
	a, b, c := bs[0].(map[string]any), bs[1].(map[string]any), bs[2].(map[string]any)
	if a["state"] != "up" || a["state6"] != "up" || a["address6"] != "fd00::11" || a["conns"] != 650.0 || a["inactive_conns"] != 17.0 {
		t.Fatalf("backend a: %v", a)
	}
	// Up over IPv4, inhibited (weight 0) over IPv6: the families are reported apart.
	if b["state"] != "up" || b["state6"] != "down" {
		t.Fatalf("backend b: %v", b)
	}
	if c["state"] != "up" || c["state6"] != nil || c["address6"] != nil {
		t.Fatalf("backend c: %v", c)
	}
}

func TestDrainCoversBothFamilies(t *testing.T) {
	fake := &execx.Fake{}
	r := NewWithDirs(services.Host{R: fake}, config.Dirs{State: t.TempDir()})
	spec, _ := r.Decode([]byte(dualIPVSSpecJSON))
	if err := r.SetDrained(context.Background(), spec, "dns-b-2", true); err != nil {
		t.Fatal(err)
	}
	var edits []string
	for _, c := range fake.Calls {
		if c.Name == "ipvsadm" {
			edits = append(edits, c.Joined())
		}
	}
	want := "ipvsadm -e -u 10.0.0.53:53 -r 10.0.0.12:53 -g -w 0\nipvsadm -e -u [fd00::53]:53 -r [fd00::12]:53 -g -w 0"
	if strings.Join(edits, "\n") != want {
		t.Fatalf("drain argv:\n%s", strings.Join(edits, "\n"))
	}
}

func TestVIP6Owner(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	r.Interfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "lo", Flags: net.FlagLoopback}, {Name: "eth0"}}, nil
	}
	r.Addrs = func(i net.Interface) ([]net.Addr, error) {
		if i.Name == "eth0" {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("fd00::53"), Mask: net.CIDRMask(64, 128)}}, nil
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("fd00::54"), Mask: net.CIDRMask(128, 128)}}, nil
	}
	if !r.VIPOwner("fd00::53/64") || r.VIPOwner("fd00::54/64") {
		t.Fatal("IPv6 VIP ownership wrong")
	}
}
