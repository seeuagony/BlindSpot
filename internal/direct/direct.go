// Package direct keeps the list of networks that peers reach straight from the entry
// server. A copy ships inside the binary, so it works before the first download.
package direct

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const URL = "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru-ipv4.txt"

// File is where the agent keeps the last downloaded list.
const File = "/var/lib/blindspot-agent/direct.txt"

//go:embed ru.txt
var builtin string

// List is a checked set of networks.
type List struct {
	Nets []string
	Date int64
}

func Builtin() List {
	l, err := Parse(builtin)
	if err != nil {
		panic(err)
	}
	return l
}

// Parse checks a list as a whole. All Russian networks together are about 1.1% of
// IPv4; a list that covers far more would quietly send peers past the exit node.
func Parse(text string) (l List, err error) {
	var total uint64
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if d, ok := strings.CutPrefix(s, "# Date: "); ok {
			if t, err := time.Parse("2006-01-02", d); err == nil {
				l.Date = t.Unix()
			}
		}
		if s == "" || s[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !Public(p) {
			return List{}, fmt.Errorf("bad network in the list: %.40q", s)
		}
		total += 1 << (32 - p.Bits())
		l.Nets = append(l.Nets, p.String())
	}
	if err := sc.Err(); err != nil {
		return List{}, err
	}
	if len(l.Nets) < 3000 || len(l.Nets) > 60000 || total > 90<<20 {
		return List{}, errors.New("the list has an unexpected size")
	}
	return l, nil
}

// Text is the form Parse reads.
func (l List) Text() string {
	return "# Date: " + time.Unix(l.Date, 0).UTC().Format("2006-01-02") + "\n" + strings.Join(l.Nets, "\n") + "\n"
}

var reserved = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

// Private lists the networks that are never on the internet.
func Private() string {
	return "10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16"
}

// Public reports whether p is a clean IPv4 network on the internet.
func Public(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
		return false
	}
	for _, r := range reserved {
		if r.Overlaps(p) {
			return false
		}
	}
	return true
}

// Item turns an exception into a network ("1.2.3.0/24", "1.2.3.4/32") or, for a
// domain, returns it in name.
func Item(s string) (net, name string, err error) {
	if a, e := netip.ParseAddr(s); e == nil && a.Is4() {
		s = a.String() + "/32"
	}
	if strings.Contains(s, "/") {
		p, e := netip.ParsePrefix(s)
		if e != nil || !Public(p) {
			return "", "", fmt.Errorf("%.60s is not a public IPv4 network", s)
		}
		return p.String(), "", nil
	}
	return "", strings.ToLower(s), nil
}

// Split takes what a person types: commas, spaces, new lines.
func Split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' })
}
