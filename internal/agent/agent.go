// Package agent is the only part of the entry server that runs as root. It accepts
// a small, validated description of the wanted state over a unix socket.
package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"blindspot/internal/core"
	"blindspot/internal/direct"
	"blindspot/internal/linux"
)

type Keys struct {
	Clients string `json:"clients"`
	Exit    string `json:"exit"`
}

type Agent struct {
	fixed core.Fixed
	keys  Keys

	mu    sync.Mutex
	want  core.Desired
	rules string
	err   string
	join  bool
	list  direct.List
	addrs map[string]map[string]time.Time // domain, address, last seen
	wan   string                          // interface that direct access uses now
	kick  chan struct{}

	sysMu sync.Mutex
	sys   core.Sys
}

const rulePref = 10187

func Run() error {
	a := &Agent{addrs: map[string]map[string]time.Time{}, kick: make(chan struct{}, 1)}
	if err := core.ReadJSON(core.FixedFile, &a.fixed); err != nil {
		return err
	}
	if err := core.ReadJSON(core.KeysFile, &a.keys); err != nil {
		return err
	}
	if err := core.ReadJSON(core.AgentState, &a.want); err != nil {
		a.want = core.Desired{Settings: core.DefaultSettings(a.fixed.Endpoint)}
	}
	a.want.JoinOpen = false
	a.loadList()
	a.apply()
	a.kick <- struct{}{}
	go a.resolve()
	go func() {
		for range time.Tick(20 * time.Second) {
			a.apply()
		}
	}()
	go func() {
		for {
			s := linux.System()
			a.sysMu.Lock()
			a.sys = s
			a.sysMu.Unlock()
			time.Sleep(5 * time.Second)
		}
	}()

	l, err := listen()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", a.status)
	mux.HandleFunc("PUT /desired", a.put)
	mux.HandleFunc("PUT /direct", a.putList)
	mux.HandleFunc("GET /probe", a.probe)
	mux.HandleFunc("POST /diag", a.diag)
	log.Printf("agent ready on %s", core.AgentSock)
	return (&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}).Serve(l)
}

func listen() (net.Listener, error) {
	gid := 0
	if g, err := user.LookupGroup("blindspot"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	dir := filepath.Dir(core.AgentSock)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	_ = os.Chown(dir, 0, gid)
	_ = os.Chmod(dir, 0o750)
	_ = os.Remove(core.AgentSock)
	l, err := net.Listen("unix", core.AgentSock)
	if err != nil {
		return nil, err
	}
	_ = os.Chown(core.AgentSock, 0, gid)
	return l, os.Chmod(core.AgentSock, 0o660)
}

func (a *Agent) apply() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.applyLocked(); err != nil {
		if a.err != err.Error() {
			log.Printf("apply: %v", err)
		}
		a.err = err.Error()
	} else {
		a.err = ""
	}
}

func (a *Agent) applyLocked() error {
	f, w := a.fixed, a.want
	// The firewall and the unreachable route come first: there is no moment when
	// client packets could leave through the entry server itself.
	d := a.directRules()
	if r := core.RulesEntry(f, w.Settings, d); r != a.rules || !linux.HaveRules() {
		if err := linux.LoadRules(r); err != nil {
			return err
		}
		a.rules = r
	}
	table := strconv.Itoa(f.Table)
	if err := linux.Route("unreachable", "default", "metric", "4278198272", "table", table); err != nil {
		return err
	}
	if err := linux.EnsureRule(rulePref, "iif", core.IfClients, "lookup", table); err != nil {
		return err
	}
	var mark []string
	if d != nil {
		if err := linux.LooseRP(d.WAN); err != nil {
			return err
		}
		mark = []string{"fwmark", fmt.Sprintf("0x%x", core.DirectMark), "iif", core.IfClients, "lookup", "main"}
	}
	if err := linux.EnsureRule(directPref, mark...); err != nil {
		return err
	}
	if err := linux.Sysctl("net/ipv4/ip_forward", "1"); err != nil {
		return err
	}

	exit := linux.Link{Name: core.IfExit, Private: a.keys.Exit, Port: f.TunnelPort, MTU: w.Settings.MTU, Addr: netip.PrefixFrom(f.TunnelA(), f.TunnelNet.Bits())}
	if w.Exit != nil {
		exit.Peers = []linux.Peer{{Pub: w.Exit.Pub, PSK: w.Exit.PSK, Allowed: []string{"0.0.0.0/0"}}}
	}
	if err := exit.Ensure(); err != nil {
		return err
	}
	if err := linux.Route("default", "dev", core.IfExit, "table", table); err != nil {
		return err
	}
	clients := linux.Link{Name: core.IfClients, Private: a.keys.Clients, Port: f.ClientsPort, MTU: w.Settings.MTU, Addr: netip.PrefixFrom(f.ClientsAddr(), f.ClientsNet.Bits())}
	for _, p := range w.Peers {
		clients.Peers = append(clients.Peers, linux.Peer{Pub: p.Pub, PSK: p.PSK, Allowed: []string{p.IP.String() + "/32"}})
	}
	if err := clients.Ensure(); err != nil {
		return err
	}
	if err := linux.Route(f.ClientsNet.String(), "dev", core.IfClients, "table", table); err != nil {
		return err
	}

	for _, r := range accepts(f) {
		linux.Accept(r[0], r[1:]...)
	}
	wan := ""
	if d != nil {
		wan = d.WAN
	}
	if a.wan != "" && a.wan != wan {
		for _, r := range directAccepts(a.wan) {
			linux.Unaccept(r[0], r[1:]...)
		}
	}
	if a.wan = wan; wan != "" {
		for _, r := range directAccepts(wan) {
			linux.Accept(r[0], r[1:]...)
		}
	}
	jr := joinRule(f)
	if w.JoinOpen {
		linux.Accept(jr[0], jr[1:]...)
	} else if a.join {
		linux.Unaccept(jr[0], jr[1:]...)
	}
	a.join = w.JoinOpen
	return nil
}

func joinRule(f core.Fixed) []string {
	return []string{"INPUT", "-p", "tcp", "--dport", strconv.Itoa(f.JoinPort)}
}

func accepts(f core.Fixed) [][]string {
	return [][]string{
		{"INPUT", "-p", "udp", "--dport", strconv.Itoa(f.ClientsPort)},
		{"INPUT", "-p", "udp", "--dport", strconv.Itoa(f.TunnelPort)},
		{"INPUT", "-i", core.IfClients, "-d", f.ClientsAddr().String(), "-p", "tcp", "--dport", strconv.Itoa(f.PanelPort)},
		{"INPUT", "-i", core.IfExit, "-d", f.TunnelA().String(), "-p", "tcp", "--dport", strconv.Itoa(f.NodePort)},
		{"INPUT", "-i", core.IfClients, "-p", "icmp"},
		{"INPUT", "-i", core.IfExit, "-p", "icmp"},
		{"FORWARD", "-i", core.IfClients, "-o", core.IfExit},
		{"FORWARD", "-i", core.IfExit, "-o", core.IfClients},
	}
}

// Teardown removes everything the agent created.
func Teardown() {
	var f core.Fixed
	if core.ReadJSON(core.FixedFile, &f) != nil {
		return
	}
	linux.DeleteLink(core.IfClients)
	linux.DeleteLink(core.IfExit)
	_, _ = linux.Run("", "ip", "-4", "rule", "del", "pref", strconv.Itoa(rulePref))
	_, _ = linux.Run("", "ip", "-4", "rule", "del", "pref", strconv.Itoa(directPref))
	_, _ = linux.Run("", "ip", "-4", "route", "flush", "table", strconv.Itoa(f.Table))
	_, _ = linux.Run("", "nft", "delete", "table", "inet", "blindspot")
	all := append(accepts(f), joinRule(f))
	if wan, _ := linux.DefaultWAN(); wan != "" {
		all = append(all, directAccepts(wan)...)
	}
	for _, r := range all {
		linux.Unaccept(r[0], r[1:]...)
	}
}

func (a *Agent) put(w http.ResponseWriter, r *http.Request) {
	var d core.Desired
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := d.Validate(a.fixed); err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	if s := d.Settings; s.Direct && s.DirectAddr != "" && !linux.HasAddr(s.DirectAddr) {
		http.Error(w, "address "+s.DirectAddr+" is not assigned to the entry server", 422)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case a.kick <- struct{}{}:
	default:
	}
	a.want = d
	if err := a.applyLocked(); err != nil {
		a.err = err.Error()
		log.Printf("apply: %v", err)
		http.Error(w, err.Error(), 500)
		return
	}
	a.err = ""
	if err := core.WriteJSON(core.AgentState, d, 0o600); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.WriteHeader(204)
}

func (a *Agent) status(w http.ResponseWriter, _ *http.Request) {
	var s core.AgentStatus
	a.mu.Lock()
	s.Error = a.err
	s.Direct = core.DirectInfo{Count: len(a.list.Nets), Date: a.list.Date}
	a.mu.Unlock()
	s.ClientsPub, _ = core.Public(a.keys.Clients)
	s.ExitPub, _ = core.Public(a.keys.Exit)
	_, s.Peers, _ = linux.Dump(core.IfClients)
	if _, e, _ := linux.Dump(core.IfExit); len(e) > 0 {
		s.Exit = &e[0]
	}
	a.sysMu.Lock()
	s.Sys = a.sys
	a.sysMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s)
}

// probe goes to the internet the way a client does: from the clients subnet, through
// the tunnel and the NAT of the exit node.
func (a *Agent) probe(w http.ResponseWriter, _ *http.Request) {
	if _, err := linux.Reach(core.IfExit, a.fixed.ClientsAddr()); err != nil {
		http.Error(w, "internet is unreachable through the exit node", 502)
		return
	}
	w.WriteHeader(204)
}

func (a *Agent) diag(w http.ResponseWriter, r *http.Request) {
	var q struct{ IP netip.Addr }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&q) != nil || !core.UsableIP(a.fixed, q.IP) {
		http.Error(w, "bad address", 422)
		return
	}
	a.mu.Lock()
	mtu := a.want.Settings.MTU
	a.mu.Unlock()
	var out []core.Check
	var wg sync.WaitGroup
	var small, big core.Check
	wg.Add(2)
	probe := func(c *core.Check, size int) {
		defer wg.Done()
		_, loss, err := linux.Ping(core.IfClients, q.IP, size, 10, true)
		*c = core.Check{Name: fmt.Sprintf("ICMP %d B", size), Path: "peer", Result: fmt.Sprintf("%.0f%% loss", loss*100), OK: err == nil && loss < .15}
	}
	go probe(&small, 56)
	go probe(&big, 1150)
	wg.Wait()
	out = append(out, small, big)
	if small.OK {
		lo, hi := 500, mtu-28
		if _, _, err := linux.Ping(core.IfClients, q.IP, hi, 3, true); err == nil {
			lo = hi
		}
		for hi-lo > 7 {
			mid := (lo + hi + 1) / 2
			if _, _, err := linux.Ping(core.IfClients, q.IP, mid, 2, true); err == nil {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		out = append(out, core.Check{Name: "Largest packet", Path: "peer", Result: fmt.Sprintf("%d B", lo+28), OK: lo+28 >= mtu-8})
	}
	ms, loss, err := linux.Ping(core.IfExit, a.fixed.TunnelB(), 56, 5, false)
	res := fmt.Sprintf("%.0f ms, %.0f%% loss", ms, loss*100)
	if err != nil {
		res = "no reply"
	}
	out = append(out, core.Check{Name: "Tunnel", Path: "exit", Result: res, OK: err == nil && loss < .3})
	ms, err = linux.Reach(core.IfExit, a.fixed.ClientsAddr())
	res = fmt.Sprintf("%.0f ms", ms)
	if err != nil {
		res = "unreachable"
	}
	out = append(out, core.Check{Name: "Internet", Path: "internet", Result: res, OK: err == nil})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
