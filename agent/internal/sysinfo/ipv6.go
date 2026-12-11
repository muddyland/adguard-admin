package sysinfo

import (
	"net"
	"os"
	"strconv"
	"strings"
)

// IPv6Addr is one IPv6 address configured on the host.
type IPv6Addr struct {
	Address   string `json:"address"`
	PrefixLen int    `json:"prefix_len"`
	Interface string `json:"interface"`
}

// Flags from linux/if_addr.h, as /proc/net/if_inet6 prints them.
const (
	ifaTemporary  = 0x01
	ifaDADFailed  = 0x08
	ifaDeprecated = 0x20
	ifaTentative  = 0x40
)

// IPv6Addresses lists the host's stable global IPv6 addresses (global and
// unique-local scope), leaving out loopback, privacy (temporary) addresses
// and any that are deprecated or have not passed duplicate address detection:
// the control plane uses them as VRRP and IPVS endpoints, which must not
// change under it.
func IPv6Addresses() []IPv6Addr {
	raw, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return []IPv6Addr{}
	}
	return parseIfInet6(string(raw))
}

// parseIfInet6 parses lines like
// "fd000000000000000000000000000011 02 40 00 80     eth0"
// (address, ifindex, prefix length, scope, flags, name; all hex but the name).
func parseIfInet6(text string) []IPv6Addr {
	out := []IPv6Addr{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 || f[5] == "lo" {
			continue
		}
		scope, err1 := strconv.ParseUint(f[3], 16, 8)
		flags, err2 := strconv.ParseUint(f[4], 16, 32)
		plen, err3 := strconv.ParseUint(f[2], 16, 8)
		if err1 != nil || err2 != nil || err3 != nil || scope != 0 {
			continue
		}
		if flags&(ifaTemporary|ifaDADFailed|ifaDeprecated|ifaTentative) != 0 {
			continue
		}
		ip := make(net.IP, 16)
		ok := true
		for i := 0; i < 16; i++ {
			b, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			ip[i] = byte(b)
		}
		if !ok || ip.To4() != nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		out = append(out, IPv6Addr{Address: ip.String(), PrefixLen: int(plen), Interface: f[5]})
	}
	return out
}
