package main

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestParseFeed(t *testing.T) {
	secret := "00112233445566778899aabbccddeeff"
	inputs := []string{
		`[{"server":"proxy.example.com","port":"443","secret":"` + secret + `"}]`,
		`{"proxies":[{"server":"proxy.example.com","port":443,"secret":"` + secret + `"}]}`,
		"https://t.me/proxy?server=proxy.example.com&port=443&secret=" + secret,
		`<a href="tg://webproxy?server=proxy.example.com&amp;secret=` + secret + `">connect</a>`,
	}
	for _, input := range inputs {
		got := parseFeed([]byte(input))
		if len(got) != 1 || got[0].Server != "proxy.example.com" {
			t.Fatalf("unexpected parse result %#v", got)
		}
	}
}

func TestCandidateRotation(t *testing.T) {
	small := []entry{{Server: "small", Secret: "1"}}
	large := make([]entry, 93)
	for i := range large {
		large[i] = entry{Server: fmt.Sprint(i), Secret: "2"}
	}
	previous := append([]entry{small[0]}, large[:25]...)
	seen := make(map[string]bool)
	for slot := 0; slot < 10; slot++ {
		mt, web := chooseCandidates([][]entry{small, large}, previous, 30, slot)
		if len(mt) != 30 || len(web) != 0 || mt[0] != small[0] {
			t.Fatalf("invalid selection in slot %d", slot)
		}
		for _, p := range mt {
			seen[p.key()] = true
		}
	}
	if len(seen) != len(small)+len(large) {
		t.Fatalf("rotation covered %d candidates", len(seen))
	}
}

func TestPublicIP(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "100.100.100.200", "169.254.169.254", "::ffff:127.0.0.1", "fd00:ec2::254"} {
		if publicIP(netip.MustParseAddr(addr)) {
			t.Errorf("private address %s allowed", addr)
		}
	}
}

func TestSourceProtocolAndPreviousEntries(t *testing.T) {
	mt := entry{Server: "mt.example", Port: 443, Secret: "mt"}
	web := entry{Server: "web.example", Via: "https", Secret: "web"}
	retiredMT := entry{Server: "old-mt.example", Port: 443, Secret: "old"}
	retiredWeb := entry{Server: "old-web.example", Via: "websocket", Secret: "old"}
	fromMT := filterSource([]entry{mt, retiredWeb}, "mtproto")
	fromWeb := filterSource([]entry{web, retiredMT}, "web")
	a, b := chooseCandidates([][]entry{fromMT, fromWeb}, []entry{retiredMT, retiredWeb}, 20, 0)
	if len(a) != 1 || len(b) != 1 || a[0] != mt || b[0] != web {
		t.Fatalf("unexpected selected candidates: %#v %#v", a, b)
	}
}
