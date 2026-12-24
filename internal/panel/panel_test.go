package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"blindspot/internal/core"
)

func TestPBKDF2(t *testing.T) { // RFC 7914, section 11
	got := hex.EncodeToString(pbkdf2([]byte("passwd"), []byte("salt"), 1, 64, sha256.New))
	if got != "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783" {
		t.Fatal(got)
	}
}

func TestTOTP(t *testing.T) { // RFC 6238, appendix B, last six digits
	s := b32.EncodeToString([]byte("12345678901234567890"))
	for sec, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := totp(s, sec/30); got != want {
			t.Errorf("%d: %s, want %s", sec, got, want)
		}
	}
	now := time.Now().Unix() / 30
	if checkCode(s, totp(s, now), now) != 0 || checkCode(s, totp(s, now), now-1) != now {
		t.Error("a code must work exactly once")
	}
}

func TestKeyReuse(t *testing.T) {
	core.AuditFile = t.TempDir() + "/audit.jsonl"
	run := func(ips ...string) *Peer {
		p, x := &Panel{}, &Peer{Name: "x"}
		p.s.Security = Security{ReusePerMin: 4, SuspendReuse: true}
		now := time.Now()
		for i, ip := range ips {
			x.Endpoint = ip + ":1000"
			p.watch(x, now.Add(time.Duration(i)*5*time.Second))
		}
		return x
	}
	if run("1.1.1.1", "2.2.2.2").Suspended {
		t.Error("Wi-Fi to LTE is not reuse")
	}
	if run("1.1.1.1", "2.2.2.2", "1.1.1.1", "2.2.2.2").Suspended {
		t.Error("bad signal at the door is not reuse yet")
	}
	if !run("1.1.1.1", "2.2.2.2", "1.1.1.1", "2.2.2.2", "1.1.1.1", "2.2.2.2").Suspended {
		t.Error("two devices with one key were not noticed")
	}
}

func TestAddresses(t *testing.T) {
	f := core.DefaultFixed()
	f.ClientsNet = netip.MustParsePrefix("10.9.0.0/29")
	p := &Panel{fixed: f}
	n := 0
	for ; ; n++ {
		ip, err := p.nextIP()
		if err != nil {
			break
		}
		p.s.Peers = append(p.s.Peers, &Peer{IP: ip})
	}
	if n != 5 { // .2 to .6
		t.Errorf("%d addresses in a /29", n)
	}
}

func TestSettings(t *testing.T) {
	good := core.DefaultSettings("vpn.example.com")
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*core.Settings){
		"wan":      func(s *core.Settings) { s.WAN = `eth0" drop; #` },
		"endpoint": func(s *core.Settings) { s.Endpoint = "a b" },
		"snat":     func(s *core.Settings) { s.NATMode, s.SNATAddr = "snat", "1.2.3.4; flush ruleset" },
		"dns":      func(s *core.Settings) { s.DNS = "1.1.1.1\nPostUp = id" },
		"allowed":  func(s *core.Settings) { s.AllowedIPs = "0.0.0.0/0\nx" },
		"mtu":      func(s *core.Settings) { s.MTU = 100 },
		"source":   func(s *core.Settings) { s.DirectAddr = "1.2.3.4 }; drop" },
		"direct":   func(s *core.Settings) { s.DirectAdd = "ya.ru, 10.0.0.0/8" },
		"skip":     func(s *core.Settings) { s.DirectSkip = "ya.ru }; flush" },
	} {
		s := good
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
