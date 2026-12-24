// Package core holds the types shared by the panel, the root agent and the exit
// node, together with their validation and the generated firewall rules.
package core

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"blindspot/internal/direct"
)

const (
	IfClients = "bs-clients"
	IfExit    = "bs-exit"

	EtcDir     = "/etc/blindspot"
	FixedFile  = EtcDir + "/install.json"
	KeysFile   = EtcDir + "/keys.json"
	NodeFile   = EtcDir + "/node.json"
	AgentState = "/var/lib/blindspot-agent/desired.json"
	PanelState = "/var/lib/blindspot/state.json"
	AgentSock  = "/run/blindspot-agent/agent.sock"
	CtlSock    = "/run/blindspot-panel/ctl.sock"
	LibDir     = "/usr/local/lib/blindspot"
)

var Version = "0.2.0"

// AuditFile is a variable only for the tests.
var AuditFile = "/var/lib/blindspot/audit.jsonl"

// Fixed is chosen at install time. Changing any of it breaks issued configs.
type Fixed struct {
	Endpoint    string       `json:"endpoint"`
	ClientsNet  netip.Prefix `json:"clients_net"`
	TunnelNet   netip.Prefix `json:"tunnel_net"`
	ClientsPort int          `json:"clients_port"`
	TunnelPort  int          `json:"tunnel_port"`
	PanelPort   int          `json:"panel_port"`
	NodePort    int          `json:"node_port"`
	JoinPort    int          `json:"join_port"`
	Table       int          `json:"table"`
}

func DefaultFixed() Fixed {
	return Fixed{
		ClientsNet: netip.MustParsePrefix("10.87.0.0/24"), TunnelNet: netip.MustParsePrefix("10.88.0.0/30"),
		ClientsPort: 51832, TunnelPort: 51831, PanelPort: 7777, NodePort: 7778, JoinPort: 8443, Table: 187,
	}
}

func (f Fixed) ClientsAddr() netip.Addr { return f.ClientsNet.Masked().Addr().Next() }
func (f Fixed) TunnelA() netip.Addr     { return f.TunnelNet.Masked().Addr().Next() }
func (f Fixed) TunnelB() netip.Addr     { return f.TunnelA().Next() }

func (f Fixed) Validate() error {
	if !ValidHost(f.Endpoint) {
		return errors.New("endpoint must be an IP address or a domain name")
	}
	for _, p := range []netip.Prefix{f.ClientsNet, f.TunnelNet} {
		if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() {
			return fmt.Errorf("%s is not a private IPv4 subnet", p)
		}
	}
	if f.ClientsNet.Bits() < 16 || f.ClientsNet.Bits() > 29 || f.TunnelNet.Bits() > 30 {
		return errors.New("clients subnet must be /16 to /29, tunnel subnet at least /30")
	}
	if f.ClientsNet.Overlaps(f.TunnelNet) {
		return errors.New("clients and tunnel subnets overlap")
	}
	seen := map[int]bool{}
	for _, p := range []int{f.ClientsPort, f.TunnelPort, f.PanelPort, f.NodePort, f.JoinPort} {
		if p < 1024 || p > 65535 || seen[p] {
			return errors.New("ports must be unique and between 1024 and 65535")
		}
		seen[p] = true
	}
	if f.Table < 1 || f.Table > 252 {
		return errors.New("routing table must be between 1 and 252")
	}
	return nil
}

// Settings can be changed from the panel at any time.
type Settings struct {
	Endpoint   string `json:"endpoint"`
	MTU        int    `json:"mtu"`
	Keepalive  int    `json:"keepalive"`
	DNS        string `json:"dns"`
	AllowedIPs string `json:"allowed_ips"`
	NAT        bool   `json:"nat"`
	NATMode    string `json:"nat_mode"`
	SNATAddr   string `json:"snat_addr"`
	WAN        string `json:"wan"`
	Isolation  bool   `json:"isolation"`
	MSSClamp   bool   `json:"mss_clamp"`
	Rollback   int    `json:"rollback"`
	Guard      bool   `json:"guard"`       // peers reach nothing on the servers but the panel
	Direct     bool   `json:"direct"`      // Russian networks leave from the entry server
	DirectAddr string `json:"direct_addr"` // source address for them, empty for the main one
	DirectAdd  string `json:"direct_add"`
	DirectSkip string `json:"direct_skip"`
}

func DefaultSettings(endpoint string) Settings {
	return Settings{Endpoint: endpoint, MTU: 1280, Keepalive: 25, DNS: "1.1.1.1", AllowedIPs: "0.0.0.0/0, ::/0",
		NAT: true, NATMode: "masquerade", Isolation: true, MSSClamp: true, Rollback: 60, Guard: true}
}

var (
	reIface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
	reHost  = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$`)
	reName  = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} _.-]{0,39}$`)
)

func ValidIface(s string) bool { return reIface.MatchString(s) }
func ValidName(s string) bool  { return reName.MatchString(s) && !strings.HasSuffix(s, " ") }
func ValidHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is4() && !a.IsUnspecified()
	}
	return len(s) < 254 && reHost.MatchString(s)
}

func (s Settings) Validate() error {
	switch {
	case !ValidHost(s.Endpoint):
		return errors.New("endpoint must be an IPv4 address or a domain name")
	case s.MTU < 1200 || s.MTU > 1440:
		return errors.New("MTU must be between 1200 and 1440")
	case s.Keepalive < 0 || s.Keepalive > 300:
		return errors.New("keepalive must be between 0 and 300")
	case s.Rollback < 20 || s.Rollback > 600:
		return errors.New("auto-rollback must be between 20 and 600 seconds")
	case s.NATMode != "masquerade" && s.NATMode != "snat":
		return errors.New("unknown NAT mode")
	case s.WAN != "" && !ValidIface(s.WAN):
		return errors.New("bad WAN interface name")
	}
	if s.NAT && s.NATMode == "snat" {
		if a, err := netip.ParseAddr(s.SNATAddr); err != nil || !a.Is4() {
			return errors.New("SNAT address must be an IPv4 address")
		}
	}
	for _, d := range SplitList(s.DNS) {
		if _, err := netip.ParseAddr(d); err != nil {
			return errors.New("DNS must be a list of IP addresses")
		}
	}
	list := SplitList(s.AllowedIPs)
	if len(list) == 0 {
		return errors.New("allowed IPs cannot be empty")
	}
	for _, d := range list {
		if _, err := netip.ParsePrefix(d); err != nil {
			return errors.New("allowed IPs must be a list of subnets")
		}
	}
	if s.DirectAddr != "" {
		if a, err := netip.ParseAddr(s.DirectAddr); err != nil || !a.Is4() || a.IsUnspecified() {
			return errors.New("source address must be an IPv4 address")
		}
	}
	for _, l := range []string{s.DirectAdd, s.DirectSkip} {
		items := direct.Split(l)
		if len(items) > 200 {
			return errors.New("no more than 200 exceptions")
		}
		for _, x := range items {
			if _, name, err := direct.Item(x); err != nil {
				return err
			} else if name != "" && !ValidHost(name) {
				return fmt.Errorf("%.60s is not a domain or a network", x)
			}
		}
	}
	return nil
}

func SplitList(s string) (out []string) {
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return
}

type WGPeer struct {
	Pub string     `json:"pub"`
	PSK string     `json:"psk"`
	IP  netip.Addr `json:"ip"`
}

type ExitPeer struct {
	Pub string `json:"pub"`
	PSK string `json:"psk"`
}

// Desired is everything the panel may ask the root agent to configure.
type Desired struct {
	Peers    []WGPeer  `json:"peers"`
	Exit     *ExitPeer `json:"exit"`
	Settings Settings  `json:"settings"`
	JoinOpen bool      `json:"join_open"`
}

func (d Desired) Validate(f Fixed) error {
	if err := d.Settings.Validate(); err != nil {
		return err
	}
	ips, pubs := map[netip.Addr]bool{}, map[string]bool{}
	for _, p := range d.Peers {
		if !ValidKey(p.Pub) || !ValidKey(p.PSK) || pubs[p.Pub] {
			return errors.New("bad or duplicate peer key")
		}
		if !UsableIP(f, p.IP) || ips[p.IP] {
			return fmt.Errorf("bad or duplicate peer address %s", p.IP)
		}
		ips[p.IP], pubs[p.Pub] = true, true
	}
	if d.Exit != nil && (!ValidKey(d.Exit.Pub) || !ValidKey(d.Exit.PSK)) {
		return errors.New("bad exit node key")
	}
	return nil
}

// UsableIP reports whether a client may get this address.
func UsableIP(f Fixed, a netip.Addr) bool {
	n := f.ClientsNet
	if !a.IsValid() || !n.Contains(a) || a == n.Addr() || a == f.ClientsAddr() {
		return false
	}
	return n.Contains(a.Next()) // the last address is the broadcast one
}

type Sys struct {
	CPU      float64 `json:"cpu"`
	RAMUsed  uint64  `json:"ram_used"`
	RAMTotal uint64  `json:"ram_total"`
	Uptime   int64   `json:"uptime"`
}

type PeerStat struct {
	Pub       string `json:"pub"`
	Endpoint  string `json:"endpoint"`
	Handshake int64  `json:"handshake"`
	Rx        uint64 `json:"rx"`
	Tx        uint64 `json:"tx"`
}

type AgentStatus struct {
	ClientsPub string     `json:"clients_pub"`
	ExitPub    string     `json:"exit_pub"`
	Peers      []PeerStat `json:"peers"`
	Exit       *PeerStat  `json:"exit"`
	Sys        Sys        `json:"sys"`
	Error      string     `json:"error"`
	Direct     DirectInfo `json:"direct"`
}

// DirectInfo describes the list of networks the agent uses.
type DirectInfo struct {
	Count int   `json:"count"`
	Date  int64 `json:"date"`
}

type Check struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Result string `json:"result"`
	OK     bool   `json:"ok"`
}

// Sync is what the exit node reports; SyncReply is what it gets back.
type Sync struct {
	Rev      int     `json:"rev"`
	Failed   int     `json:"failed"`
	Error    string  `json:"error"`
	Internet bool    `json:"internet"`
	RTT      float64 `json:"rtt"`
	Loss     float64 `json:"loss"`
	WAN      string  `json:"wan"`
	WANIP    string  `json:"wan_ip"`
	Sys      Sys     `json:"sys"`
	Version  string  `json:"version"`
}

type SyncReply struct {
	Rev       int      `json:"rev"`
	Settings  Settings `json:"settings"`
	Confirmed bool     `json:"confirmed"`
}

type JoinRequest struct {
	Pub string `json:"pub"`
}

// NodeConfig is stored on the exit node.
type NodeConfig struct {
	Private    string       `json:"private"`
	ServerPub  string       `json:"server_pub"`
	PSK        string       `json:"psk"`
	Endpoint   string       `json:"endpoint"`
	TunnelNet  netip.Prefix `json:"tunnel_net"`
	ClientsNet netip.Prefix `json:"clients_net"`
	NodePort   int          `json:"node_port"`
	Token      string       `json:"token"`
	Rev        int          `json:"rev"`
	Settings   Settings     `json:"settings"`
}

func (c NodeConfig) A() netip.Addr { return c.TunnelNet.Masked().Addr().Next() }
func (c NodeConfig) B() netip.Addr { return c.A().Next() }

// DirectMark is set on packets that leave from the entry server.
const DirectMark = 0x18700

// DirectRules is what RulesEntry needs to let some networks out of the entry server.
type DirectRules struct {
	WAN  string
	Nets []string // go direct
	Skip []string // but these never do
}

// RulesEntry is the nftables ruleset of the entry server. Without d nothing a peer
// sends can leave from this server.
func RulesEntry(f Fixed, s Settings, d *DirectRules) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	set := func(name string, items []string) {
		p("  set %s {", name)
		p("    type ipv4_addr; flags interval; auto-merge;")
		if len(items) > 0 {
			p("    elements = { %s }", strings.Join(items, ", "))
		}
		p("  }")
	}
	p("table inet blindspot {")
	if d != nil {
		set("direct", d.Nets)
		set("via_exit", d.Skip)
		p("  chain prerouting {")
		p("    type filter hook prerouting priority -150; policy accept;")
		p("    iifname %q ip daddr @direct ip daddr != @via_exit meta mark set 0x%x", IfClients, DirectMark)
		p("  }")
	}
	p("  chain input {")
	p("    type filter hook input priority -5; policy accept;")
	p("    ip daddr %s tcp dport %d iifname != { %q, \"lo\" } drop", f.ClientsAddr(), f.PanelPort, IfClients)
	p("    ip daddr %s tcp dport %d iifname != { %q, \"lo\" } drop", f.TunnelA(), f.NodePort, IfExit)
	if s.Guard {
		p("    iifname { %q, %q } ct state established,related accept", IfClients, IfExit)
		p("    iifname { %q, %q } icmp type echo-request accept", IfClients, IfExit)
		p("    iifname %q ip daddr %s tcp dport %d accept", IfClients, f.ClientsAddr(), f.PanelPort)
		p("    iifname %q ip daddr %s tcp dport %d accept", IfExit, f.TunnelA(), f.NodePort)
		p("    iifname { %q, %q } drop", IfClients, IfExit)
	}
	p("  }")
	p("  chain forward {")
	p("    type filter hook forward priority -5; policy accept;")
	p("    iifname %q meta nfproto ipv6 drop", IfClients)
	if s.MSSClamp {
		p("    iifname { %q, %q } tcp flags syn tcp option maxseg size set %d", IfClients, IfExit, s.MTU-40)
		if d != nil {
			p("    iifname %q oifname %q tcp flags syn tcp option maxseg size set %d", d.WAN, IfClients, s.MTU-40)
		}
	}
	if s.Isolation {
		p("    iifname %q oifname %q drop", IfClients, IfClients)
	}
	if d != nil {
		p("    iifname %q oifname %q meta mark 0x%x accept", IfClients, d.WAN, DirectMark)
		p("    iifname %q oifname %q ct state established,related accept", d.WAN, IfClients)
	}
	p("    iifname %q oifname != { %q, %q } drop", IfClients, IfExit, IfClients)
	p("    oifname %q iifname != { %q, %q } drop", IfClients, IfExit, IfClients)
	p("    iifname %q oifname != %q drop", IfExit, IfClients)
	p("  }")
	if d != nil {
		p("  chain postrouting {")
		p("    type nat hook postrouting priority 100; policy accept;")
		if s.DirectAddr != "" {
			p("    ip saddr %s oifname %q snat ip to %s", f.ClientsNet, d.WAN, s.DirectAddr)
		} else {
			p("    ip saddr %s oifname %q masquerade", f.ClientsNet, d.WAN)
		}
		p("  }")
	}
	p("}")
	return b.String()
}

// RulesExit is the nftables ruleset of the exit node.
func RulesExit(clients netip.Prefix, s Settings, wan string) string {
	if wan == "" {
		wan = "WAN"
	}
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	p("table inet blindspot {")
	if s.Guard {
		p("  chain input {")
		p("    type filter hook input priority -5; policy accept;")
		p("    iifname %q ct state established,related accept", IfExit)
		p("    iifname %q icmp type echo-request accept", IfExit)
		p("    iifname %q drop", IfExit)
		p("  }")
	}
	p("  chain forward {")
	p("    type filter hook forward priority -5; policy accept;")
	p("    iifname %q oifname != %q drop", IfExit, wan)
	if s.Guard {
		p("    iifname %q ip daddr { %s } drop", IfExit, direct.Private())
	}
	p("    oifname %q ct state new,invalid drop", IfExit)
	p("  }")
	if s.NAT {
		p("  chain postrouting {")
		p("    type nat hook postrouting priority 100; policy accept;")
		if s.NATMode == "snat" {
			p("    ip saddr %s oifname %q snat ip to %s", clients, wan, s.SNATAddr)
		} else {
			p("    ip saddr %s oifname %q masquerade", clients, wan)
		}
		p("  }")
	}
	p("}")
	return b.String()
}

// ---- keys

func ValidKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && len(s) == 44
}

func NewPrivate() string {
	b := RandBytes(32)
	b[0] &= 248
	b[31] = b[31]&127 | 64
	return base64.StdEncoding.EncodeToString(b)
}

func Public(priv string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func NewPSK() string { return base64.StdEncoding.EncodeToString(RandBytes(32)) }

func RandBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func Token(n int) string { return hex.EncodeToString(RandBytes(n)) }

// ---- join code

const joinPrefix = "BS1-"

// JoinCode packs all an exit node needs to find the entry server and trust it: the
// address, the pin of its TLS key and a one-time token.
type JoinCode struct {
	Host  string
	Port  int
	Pin   []byte // SHA-256 of the public key
	Token string
}

func (c JoinCode) String() string {
	t, _ := hex.DecodeString(c.Token)
	b := append(append([]byte{}, c.Pin...), t...)
	return joinPrefix + base64.RawURLEncoding.EncodeToString(append(b, net.JoinHostPort(c.Host, strconv.Itoa(c.Port))...))
}

func ParseJoinCode(s string) (c JoinCode, err error) {
	bad := errors.New("this is not a join code, copy it again from the panel")
	s = strings.Join(strings.Fields(s), "") // terminals like to wrap long lines
	if !strings.HasPrefix(s, joinPrefix) {
		return c, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(s[len(joinPrefix):])
	if err != nil || len(b) < 32+20+3 {
		return c, bad
	}
	c.Pin, c.Token = b[:32], hex.EncodeToString(b[32:52])
	host, port, err := net.SplitHostPort(string(b[52:]))
	if err != nil {
		return c, bad
	}
	c.Host = host
	if c.Port, err = strconv.Atoi(port); err != nil || !ValidHost(host) || c.Port < 1 || c.Port > 65535 {
		return c, bad
	}
	return c, nil
}

// ---- files

func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// WriteJSON replaces the file atomically, so a power cut never leaves half of it.
func WriteJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	t, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	if err = t.Chmod(mode); err == nil {
		if _, err = t.Write(b); err == nil {
			err = t.Sync()
		}
	}
	if e := t.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(t.Name(), path)
}
