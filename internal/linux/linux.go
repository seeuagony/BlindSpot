// Package linux applies WireGuard, routing and firewall state on the host.
// Every function is idempotent: it is called again and again by a reconcile loop.
package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"blindspot/internal/core"
)

func Run(stdin, name string, args ...string) (string, error) {
	return RunT(15*time.Second, stdin, name, args...)
}

func RunT(d time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func LinkExists(name string) bool { _, err := net.InterfaceByName(name); return err == nil }

type Peer struct {
	Pub, PSK  string
	Allowed   []string
	Endpoint  string
	Keepalive int
}

type Link struct {
	Name, Private string
	Port, MTU     int
	Addr          netip.Prefix
	Peers         []Peer
}

// Ensure creates the interface if it is missing and syncs keys, peers, address and MTU.
// Sessions of unchanged peers survive.
func (l Link) Ensure() error {
	if !LinkExists(l.Name) {
		if _, err := Run("", "ip", "link", "add", l.Name, "type", "wireguard"); err != nil {
			if _, e := exec.LookPath("wireguard-go"); e != nil {
				return fmt.Errorf("kernel has no WireGuard and wireguard-go is not installed: %w", err)
			}
			if _, e := Run("", "wireguard-go", l.Name); e != nil {
				return e
			}
		}
		// Loose reverse path filtering: replies arrive with public source addresses.
		_ = Sysctl("net/ipv4/conf/"+l.Name+"/rp_filter", "2")
	}
	if l.Port == 0 {
		// Without a port syncconf would move the socket to a new random one every time,
		// and the other side would lose us until our next packet.
		if out, err := Run("", "wg", "show", l.Name, "listen-port"); err == nil {
			l.Port, _ = strconv.Atoi(strings.TrimSpace(out))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", l.Private)
	if l.Port > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", l.Port)
	}
	for _, p := range l.Peers {
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n", p.Pub, p.PSK, strings.Join(p.Allowed, ", "))
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.Keepalive)
		}
	}
	if _, err := Run(b.String(), "wg", "syncconf", l.Name, "/dev/stdin"); err != nil {
		return err
	}
	if _, err := Run("", "ip", "address", "replace", l.Addr.String(), "dev", l.Name); err != nil {
		return err
	}
	_, err := Run("", "ip", "link", "set", l.Name, "mtu", strconv.Itoa(l.MTU), "up")
	return err
}

// Resolve turns HOST:PORT into an IPv4 endpoint. A lookup that fails returns "": an
// existing peer then simply keeps the address it has.
func Resolve(endpoint string) string {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return endpoint
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return net.JoinHostPort(ips[0].Unmap().String(), port)
}

func DeleteLink(name string) {
	if LinkExists(name) {
		_, _ = Run("", "ip", "link", "del", name)
	}
}

func Sysctl(key, val string) error {
	p := "/proc/sys/" + key
	if cur, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(cur)) == val {
		return nil
	}
	return os.WriteFile(p, []byte(val), 0o644)
}

// LooseRP relaxes strict reverse path filtering on one interface. The strict check looks
// for the way back with the rules of the peers, finds the tunnel instead of this
// interface and drops the replies.
func LooseRP(iface string) error {
	if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + iface + "/rp_filter"); err == nil && strings.TrimSpace(string(b)) == "2" {
		return nil
	}
	for _, i := range []string{"all", iface} {
		if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + i + "/rp_filter"); err == nil && strings.TrimSpace(string(b)) == "1" {
			return Sysctl("net/ipv4/conf/"+iface+"/rp_filter", "2")
		}
	}
	return nil
}

// EnsureRule keeps exactly one policy rule at the given priority, for example
// "iif X lookup 187" or "fwmark 0x1 lookup main".
func EnsureRule(pref int, rule ...string) error {
	n := strconv.Itoa(pref)
	out, err := Run("", "ip", "-4", "rule", "show", "pref", n)
	if err != nil {
		return err
	}
	out = strings.TrimSpace(out)
	if strings.Join(strings.Fields(out), " ") == n+": from all "+strings.Join(rule, " ") {
		return nil
	}
	if out != "" {
		for range strings.Split(out, "\n") {
			_, _ = Run("", "ip", "-4", "rule", "del", "pref", n)
		}
	}
	if len(rule) == 0 {
		return nil
	}
	_, err = Run("", "ip", append([]string{"-4", "rule", "add", "pref", n}, rule...)...)
	return err
}

func Route(args ...string) error {
	_, err := Run("", "ip", append([]string{"-4", "route", "replace"}, args...)...)
	return err
}

// LoadRules swaps the whole blindspot table in one transaction. No other table is touched.
func LoadRules(rules string) error {
	_, err := Run("table inet blindspot {}\ndelete table inet blindspot\n"+rules, "nft", "-f", "-")
	return err
}

func HaveRules() bool {
	_, err := Run("", "nft", "list", "chain", "inet", "blindspot", "forward")
	return err == nil
}

// Accept inserts ACCEPT rules for hosts where Docker or ufw set a DROP policy in
// iptables. Without iptables there is nothing to do.
func Accept(chain string, args ...string) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	rule := append(append([]string{}, args...), "-m", "comment", "--comment", "blindspot", "-j", "ACCEPT")
	if _, err := Run("", "iptables", append([]string{"-w", "-C", chain}, rule...)...); err != nil {
		_, _ = Run("", "iptables", append([]string{"-w", "-I", chain, "1"}, rule...)...)
	}
}

func Unaccept(chain string, args ...string) {
	rule := append(append([]string{"-w", "-D", chain}, args...), "-m", "comment", "--comment", "blindspot", "-j", "ACCEPT")
	for i := 0; i < 5; i++ {
		if _, err := Run("", "iptables", rule...); err != nil {
			return
		}
	}
}

func Dump(iface string) (pub string, peers []core.PeerStat, err error) {
	out, err := Run("", "wg", "show", iface, "dump")
	if err != nil {
		return "", nil, err
	}
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(l, "\t")
		if i == 0 && len(f) >= 2 {
			pub = f[1]
		} else if len(f) >= 8 {
			p := core.PeerStat{Pub: f[0]}
			if f[2] != "(none)" {
				p.Endpoint = f[2]
			}
			p.Handshake, _ = strconv.ParseInt(f[4], 10, 64)
			p.Rx, _ = strconv.ParseUint(f[5], 10, 64)
			p.Tx, _ = strconv.ParseUint(f[6], 10, 64)
			peers = append(peers, p)
		}
	}
	return
}

// DefaultWAN finds the interface and address used to reach the internet.
func DefaultWAN() (iface, ip string) {
	out, err := Run("", "ip", "-4", "route", "get", "1.1.1.1")
	if err != nil {
		return
	}
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "dev":
			iface = f[i+1]
		case "src":
			ip = f[i+1]
		}
	}
	return
}

// Ping returns the average round trip in ms and the loss share (0..1).
func Ping(iface string, to netip.Addr, size, count int, df bool) (ms, loss float64, err error) {
	args := []string{"-n", "-q", "-c", strconv.Itoa(count), "-i", "0.2", "-W", "2", "-s", strconv.Itoa(size)}
	if iface != "" {
		args = append(args, "-I", iface)
	}
	if df {
		args = append(args, "-M", "do")
	}
	out, err := RunT(20*time.Second, "", "ping", append(args, to.String())...)
	loss = 1
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, "% packet loss"); i > 0 {
			f := strings.Fields(l[:i])
			if v, e := strconv.ParseFloat(f[len(f)-1], 64); e == nil {
				loss = v / 100
			}
		}
		if strings.HasPrefix(l, "rtt ") {
			if p := strings.Split(l, "/"); len(p) > 4 {
				ms, _ = strconv.ParseFloat(p[4], 64)
			}
		}
	}
	if loss < 1 {
		err = nil
	} else if err == nil {
		err = errors.New("no reply")
	}
	return
}

// HasAddr reports whether the address is assigned to this server.
func HasAddr(ip string) bool {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.String() == ip {
			return true
		}
	}
	return false
}

// Dialer goes out through one interface with a given source address.
func Dialer(iface string, src netip.Addr) *net.Dialer {
	return &net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}, Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			e = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return e
	}}
}

// Reach opens a TCP connection that way and returns how long it took.
func Reach(iface string, src netip.Addr) (ms float64, err error) {
	d := Dialer(iface, src)
	for _, a := range []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"} {
		t := time.Now()
		var c net.Conn
		if c, err = d.Dial("tcp4", a); err == nil {
			c.Close()
			return float64(time.Since(t).Microseconds()) / 1000, nil
		}
	}
	return 0, err
}

// Lookup asks the DNS server the peers use, over the same path, so it gets the same
// answers as they do.
func Lookup(iface string, src netip.Addr, server, name string) ([]netip.Addr, error) {
	d := Dialer(iface, src)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(server, "53"))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return r.LookupNetIP(ctx, "ip4", name+".")
}

var lastIdle, lastTotal uint64

// System is called from one goroutine only.
func System() (s core.Sys) {
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
		var total, idle uint64
		for i, x := range f[1:] {
			v, _ := strconv.ParseUint(x, 10, 64)
			if i < 8 {
				total += v
			}
			if i == 3 || i == 4 {
				idle += v
			}
		}
		if lastTotal > 0 && total > lastTotal {
			s.CPU = 100 * (1 - float64(idle-lastIdle)/float64(total-lastTotal))
		}
		lastIdle, lastTotal = idle, total
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		m := map[string]uint64{}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 1 {
				v, _ := strconv.ParseUint(f[1], 10, 64)
				m[f[0]] = v * 1024
			}
		}
		s.RAMTotal, s.RAMUsed = m["MemTotal:"], m["MemTotal:"]-m["MemAvailable:"]
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		v, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		s.Uptime = int64(v)
	}
	return
}
