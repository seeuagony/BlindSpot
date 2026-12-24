package direct

import (
	"net/netip"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	l := Builtin()
	if len(l.Nets) < 10000 || l.Date == 0 {
		t.Fatal(len(l.Nets), l.Date)
	}
	again, err := Parse(l.Text())
	if err != nil || len(again.Nets) != len(l.Nets) || again.Date != l.Date {
		t.Fatal(err)
	}
	in := func(s string) bool {
		for _, n := range l.Nets {
			if netip.MustParsePrefix(n).Contains(netip.MustParseAddr(s)) {
				return true
			}
		}
		return false
	}
	if !in("77.88.55.242") || in("1.1.1.1") || in("142.250.1.1") {
		t.Error("the list is not the Russian one")
	}
	good := l.Text()
	for name, bad := range map[string]string{
		"empty": "", "html": "<html>", "private": good + "10.0.0.0/8\n", "everything": good + "0.0.0.0/0\n",
		"half the internet": good + "8.0.0.0/8\n11.0.0.0/8\n12.0.0.0/8\n13.0.0.0/8\n", "injection": good + "1.2.3.0/24 }; flush ruleset\n", "short": "1.2.3.0/24\n",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestItem(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4": "1.2.3.4/32", "1.2.3.0/24": "1.2.3.0/24", "Example.COM": "example.com"} {
		n, name, err := Item(in)
		if err != nil || n+name != want {
			t.Error(in, n, name, err)
		}
	}
	for _, bad := range []string{"10.1.2.3", "1.2.3.4/24", "::1/128", "127.0.0.1", "0.0.0.0/0"} {
		if _, _, err := Item(bad); err == nil {
			t.Error(bad, "was accepted")
		}
	}
	if strings.Join(Split("a.ru, b.ru\nc.ru;d.ru"), "|") != "a.ru|b.ru|c.ru|d.ru" {
		t.Error("split")
	}
}
