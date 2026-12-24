package core

import (
	"bytes"
	"strings"
	"testing"
)

func TestJoinCode(t *testing.T) {
	in := JoinCode{Host: "vpn.example.com", Port: 8443, Pin: bytes.Repeat([]byte{7}, 32), Token: Token(20)}
	s := in.String()
	out, err := ParseJoinCode(" " + s[:40] + "\n" + s[40:] + " ")
	if err != nil || out.Host != in.Host || out.Port != in.Port || out.Token != in.Token || !bytes.Equal(out.Pin, in.Pin) {
		t.Fatal(out, err)
	}
	for _, bad := range []string{"", "BS1-", s[4:], s[:60], "BS1-" + s, JoinCode{Host: "a b", Port: 1, Pin: in.Pin, Token: in.Token}.String()} {
		if _, err := ParseJoinCode(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestRules(t *testing.T) {
	f, s := DefaultFixed(), DefaultSettings("vpn.example.com")
	closed := RulesEntry(f, s, nil)
	if strings.Contains(closed, "masquerade") || strings.Contains(closed, "mark") {
		t.Error("without direct access nothing may leave from the entry server")
	}
	s.DirectAddr = "198.51.100.7"
	open := RulesEntry(f, s, &DirectRules{WAN: "eth0", Nets: []string{"5.8.0.0/16"}, Skip: []string{"5.8.1.0/24"}})
	for _, want := range []string{"elements = { 5.8.0.0/16 }", "elements = { 5.8.1.0/24 }", "snat ip to 198.51.100.7", `oifname "eth0" meta mark 0x18700 accept`} {
		if !strings.Contains(open, want) {
			t.Errorf("no %q in\n%s", want, open)
		}
	}
	if i, j := strings.Index(open, "meta mark 0x18700 accept"), strings.Index(open, `oifname != { "bs-exit", "bs-clients" } drop`); i < 0 || j < i {
		t.Error("the drop rule must follow the accept rule")
	}
	s.Guard = false
	if strings.Contains(RulesEntry(f, s, nil), "icmp") || strings.Contains(RulesExit(f.ClientsNet, s, "eth0"), "chain input") {
		t.Error("protection cannot be turned off")
	}
}
