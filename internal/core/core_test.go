package core

import (
	"bytes"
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
