package sysinfo

import "testing"

func TestParseIfInet6(t *testing.T) {
	text := `fd000000000000000000000000000011 02 40 00 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000021122fffe334455 02 40 20 80     eth0
20010db8000000000000000000000077 02 40 00 01     eth0
20010db8000000000000000000000078 02 40 00 20     eth0
20010db8000000000000000000000079 02 40 00 40     eth0
fd000000000000000000000000000053 01 80 00 82       lo
20010db8000000000000000000000011 03 40 00 00     ens19
`
	got := parseIfInet6(text)
	want := []IPv6Addr{
		{Address: "fd00::11", PrefixLen: 64, Interface: "eth0"},
		{Address: "2001:db8::11", PrefixLen: 64, Interface: "ens19"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
