package panel

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"blindspot/internal/core"
	"blindspot/internal/direct"
	"blindspot/web"
)

func send(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(v); err != nil {
		fail(w, 400, errors.New("bad request"))
		return false
	}
	return true
}

type handler func(http.ResponseWriter, *http.Request, *Session) error

// guard takes the lock, checks the session and turns errors into JSON.
func (p *Panel) guard(setup bool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		s := p.session(r)
		if s == nil || s.Setup != setup {
			fail(w, 401, errors.New("sign in"))
			return
		}
		if err := h(w, r, s); err != nil {
			fail(w, 422, err)
		}
	}
}

func (p *Panel) Run() error {
	if err := p.control(); err != nil {
		return err
	}
	p.mu.Lock()
	if err := p.push(); err != nil {
		log.Printf("agent: %v", err)
	}
	p.mu.Unlock()
	go p.loop()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-stop
		p.mu.Lock()
		p.save()
		os.Exit(0)
	}()
	go p.serve(net.JoinHostPort(p.fixed.TunnelA().String(), strconv.Itoa(p.fixed.NodePort)), p.nodeAPI())
	p.serve(net.JoinHostPort(p.fixed.ClientsAddr().String(), strconv.Itoa(p.fixed.PanelPort)), p.webUI())
	return nil
}

// serve waits for the WireGuard address to appear and then listens on it.
func (p *Panel) serve(addr string, h http.Handler) {
	for {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		log.Printf("listening on %s", addr)
		s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
		log.Printf("%s: %v", addr, s.Serve(l))
	}
}

func (p *Panel) webUI() http.Handler {
	m := http.NewServeMux()
	static, _ := fs.Sub(web.Files, "static")
	m.Handle("GET /", http.FileServer(http.FS(static)))
	m.HandleFunc("POST /api/login", p.login)
	m.HandleFunc("GET /api/setup", p.guard(true, p.setupGet))
	m.HandleFunc("POST /api/setup", p.guard(true, p.setupPost))
	a := func(route string, h handler) { m.HandleFunc(route, p.guard(false, h)) }
	a("POST /api/logout", p.logout)
	a("GET /api/overview", p.overview)
	a("GET /api/peers", p.peers)
	a("POST /api/peers", p.peerAdd)
	a("PATCH /api/peers/{id}", p.peerEdit)
	a("DELETE /api/peers/{id}", p.peerDelete)
	a("POST /api/freeze", p.freeze)
	a("GET /api/nodes", p.nodes)
	a("POST /api/nodes/join", p.joinOpen)
	a("DELETE /api/nodes/join", p.joinCancel)
	a("DELETE /api/nodes/exit", p.exitDelete)
	a("GET /api/network", p.network)
	a("PUT /api/network", p.networkSet)
	a("POST /api/network/preview", p.networkPreview)
	a("POST /api/network/list", p.listUpdate)
	a("GET /api/security", p.security)
	a("PUT /api/security", p.securitySet)
	a("DELETE /api/sessions", p.sessionsRevoke)
	a("DELETE /api/sessions/{id}", p.sessionRevoke)
	m.HandleFunc("POST /api/diag", p.diag)

	own := net.JoinHostPort(p.fixed.ClientsAddr().String(), strconv.Itoa(p.fixed.PanelPort))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A strict Host check stops DNS rebinding; localhost is for an SSH tunnel.
		h, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			h = r.Host
		}
		if r.Host != own && h != "localhost" && h != "127.0.0.1" {
			http.Error(w, "unknown host", 421)
			return
		}
		api := strings.HasPrefix(r.URL.Path, "/api/")
		if api && r.Method != "GET" && (r.Header.Get("X-Blindspot") != "1" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host)) {
			fail(w, 403, errors.New("cross-site request"))
			return
		}
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		if api {
			hd.Set("Cache-Control", "no-store")
		} else {
			hd.Set("Cache-Control", "no-cache")
		}
		m.ServeHTTP(w, r)
	})
}

func (p *Panel) tunnel() map[string]any {
	t := map[string]any{"up": p.tunnelUp && p.s.Exit != nil, "joined": p.s.Exit != nil, "mtu": p.settings().MTU, "handshake": 0, "error": p.agentErr}
	if p.status.Exit != nil {
		t["handshake"] = p.status.Exit.Handshake
	}
	if e := p.s.Exit; e != nil {
		t["rtt"], t["loss"], t["internet"] = e.Last.RTT, e.Last.Loss, e.Last.Internet
	}
	return t
}

func (p *Panel) entryNode() map[string]any {
	return map[string]any{"name": "entry", "role": "Entry", "ip": p.fixed.Endpoint, "online": p.agentErr == "", "sys": p.status.Sys}
}

func (p *Panel) exitNode() map[string]any {
	e := p.s.Exit
	if e == nil {
		return nil
	}
	return map[string]any{"name": e.Name, "role": "Exit", "ip": e.Last.WANIP, "online": time.Now().Unix()-e.Seen < 30, "sys": e.Last.Sys,
		"wan": e.Last.WAN, "internet": e.Last.Internet, "version": e.Last.Version, "error": e.Last.Error, "joined": e.Joined}
}

func (p *Panel) overview(w http.ResponseWriter, _ *http.Request, _ *Session) error {
	now := time.Now()
	var day, week, month uint64
	for i := 0; i < 30; i++ {
		v := p.s.Days[now.AddDate(0, 0, -i).Format("2006-01-02")]
		if i == 0 {
			day = v
		}
		if i < 7 {
			week += v
		}
		month += v
	}
	c := map[string]int{"total": len(p.s.Peers)}
	for _, x := range p.s.Peers {
		switch s := x.Status(); {
		case p.s.Frozen, s != "Online" && s != "Offline":
			c["disabled"]++
		case s == "Online":
			c["online"]++
		default:
			c["offline"]++
		}
	}
	send(w, map[string]any{"tunnel": p.tunnel(), "nodes": []any{p.entryNode(), p.exitNode()}, "peers": c, "frozen": p.s.Frozen,
		"traffic": map[string]any{"day": day, "week": week, "month": month, "rate": p.rate}, "events": p.last(6), "version": core.Version, "now": now.Unix()})
	return nil
}

func (p *Panel) view(x *Peer) map[string]any {
	st := x.Status()
	if p.s.Frozen {
		st = "Disabled"
	}
	return map[string]any{"id": x.ID, "name": x.Name, "ip": x.IP, "status": st, "endpoint": x.Endpoint, "used": x.Used, "limit": x.Limit,
		"reset": x.Reset, "handshake": x.Handshake, "expires": x.Expires, "created": x.Created, "key_date": x.KeyDate}
}

// params is what a browser needs to put a client config together.
func (p *Panel) params() map[string]any {
	s := p.s.Settings
	return map[string]any{"server": p.status.ClientsPub, "endpoint": net.JoinHostPort(s.Endpoint, strconv.Itoa(p.fixed.ClientsPort)),
		"dns": s.DNS, "mtu": s.MTU, "keepalive": s.Keepalive, "allowed_ips": s.AllowedIPs}
}

func (p *Panel) peers(w http.ResponseWriter, _ *http.Request, _ *Session) error {
	out := []any{}
	for _, x := range p.s.Peers {
		out = append(out, p.view(x))
	}
	next := ""
	if ip, err := p.nextIP(); err == nil {
		next = ip.String()
	}
	send(w, map[string]any{"peers": out, "params": p.params(), "next_ip": next, "now": time.Now().Unix()})
	return nil
}

func (p *Panel) peerAdd(w http.ResponseWriter, r *http.Request, _ *Session) error {
	var in PeerInput
	if !read(w, r, &in) {
		return nil
	}
	x, err := p.addPeer(in)
	if err != nil {
		return err
	}
	p.audit("Peer created", x.Name, clientIP(r), "OK")
	send(w, p.view(x))
	return nil
}

func (p *Panel) peerEdit(w http.ResponseWriter, r *http.Request, _ *Session) error {
	x := p.find(r.PathValue("id"))
	if x == nil {
		return errors.New("peer not found")
	}
	var in struct {
		Name     *string
		Disabled *bool
		Expires  *int64
		Limit    *uint64
		Reset    *string
		Pub, PSK string
	}
	if !read(w, r, &in) {
		return nil
	}
	old := *x
	ev := "Peer changed"
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if !core.ValidName(n) {
			return errors.New("name: 1-40 letters, digits, spaces, dots, dashes")
		}
		for _, y := range p.s.Peers {
			if y != x && strings.EqualFold(y.Name, n) {
				return errors.New("name is already used")
			}
		}
		x.Name = n
	}
	if in.Expires != nil && *in.Expires >= 0 {
		x.Expires = *in.Expires
	}
	if in.Limit != nil {
		x.Limit = *in.Limit
	}
	if in.Reset != nil && (*in.Reset == "monthly" || *in.Reset == "weekly" || *in.Reset == "never") {
		x.Reset, x.Period = *in.Reset, period(*in.Reset, time.Now())
	}
	if in.Disabled != nil {
		x.Disabled, x.Suspended = *in.Disabled, false
		ev = map[bool]string{true: "Peer disabled", false: "Peer enabled"}[*in.Disabled]
	}
	if in.Pub != "" {
		if !core.ValidKey(in.Pub) || !core.ValidKey(in.PSK) {
			*x = old
			return errors.New("bad key")
		}
		x.Pub, x.PSK, x.KeyDate, x.Suspended, x.Handshake, x.Endpoint = in.Pub, in.PSK, time.Now().Unix(), false, 0, ""
		x.ips, x.flips, x.lastRx, x.lastTx = nil, nil, 0, 0
		ev = "Key rotated"
	}
	if err := p.push(); err != nil {
		*x = old
		return err
	}
	p.audit(ev, x.Name, clientIP(r), "OK")
	p.save()
	send(w, p.view(x))
	return nil
}

func (p *Panel) peerDelete(w http.ResponseWriter, r *http.Request, _ *Session) error {
	x := p.find(r.PathValue("id"))
	if x == nil {
		return errors.New("peer not found")
	}
	p.drop(x.ID)
	if err := p.push(); err != nil {
		p.s.Peers = append(p.s.Peers, x)
		return err
	}
	p.audit("Peer deleted", x.Name, clientIP(r), "OK")
	p.save()
	send(w, map[string]bool{"ok": true})
	return nil
}

func (p *Panel) freeze(w http.ResponseWriter, r *http.Request, _ *Session) error {
	p.audit("All peers disabled", "", clientIP(r), "OK")
	p.s.Frozen = true
	p.save()
	send(w, map[string]bool{"ok": true})
	// Answer first: this request itself comes through the VPN.
	go func() {
		time.Sleep(700 * time.Millisecond)
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.push(); err != nil {
			p.agentErr = err.Error()
		}
	}()
	return nil
}

func (p *Panel) network(w http.ResponseWriter, _ *http.Request, _ *Session) error {
	out := map[string]any{"settings": p.settings(), "pending": p.s.Pending != nil, "error": p.netErr, "fixed": p.fixed}
	if p.s.Pending != nil {
		out["left"] = p.s.Pending.Deadline - time.Now().Unix()
	}
	out["rules"] = p.rules(p.settings())
	out["direct"] = map[string]any{"count": p.status.Direct.Count, "date": p.status.Direct.Date, "error": p.listErr, "busy": p.listBusy}
	send(w, out)
	return nil
}

func (p *Panel) rules(s core.Settings) map[string]string {
	wan := s.WAN
	if wan == "" && p.s.Exit != nil {
		wan = p.s.Exit.Last.WAN
	}
	var d *core.DirectRules
	if s.Direct {
		d = &core.DirectRules{WAN: "WAN", Nets: []string{fmt.Sprintf("%d networks", p.status.Direct.Count)}}
		if x := direct.Split(s.DirectAdd); len(x) > 0 {
			d.Nets = append(d.Nets, x...)
		}
		d.Skip = direct.Split(s.DirectSkip)
	}
	return map[string]string{"entry": core.RulesEntry(p.fixed, s, d), "exit": core.RulesExit(p.fixed.ClientsNet, s, wan)}
}

func (p *Panel) networkPreview(w http.ResponseWriter, r *http.Request, _ *Session) error {
	var s core.Settings
	if !read(w, r, &s) {
		return nil
	}
	if err := s.Validate(); err != nil {
		return err
	}
	send(w, p.rules(s))
	return nil
}

func (p *Panel) networkSet(w http.ResponseWriter, r *http.Request, _ *Session) error {
	var s core.Settings
	if !read(w, r, &s) {
		return nil
	}
	if err := s.Validate(); err != nil {
		return err
	}
	if p.s.Pending != nil {
		return errors.New("the previous change is still being applied")
	}
	p.netErr, p.probeErr = "", ""
	p.s.RevMax++
	p.s.Pending = &Pending{Rev: p.s.RevMax, Settings: s, Deadline: time.Now().Unix() + int64(s.Rollback)}
	if err := p.push(); err != nil {
		p.revert(err.Error())
		return err
	}
	if p.s.Exit == nil {
		p.commit()
	} else {
		p.save()
	}
	return p.network(w, r, nil)
}

func (p *Panel) security(w http.ResponseWriter, r *http.Request, cur *Session) error {
	list := []any{}
	for _, s := range p.s.Sessions {
		if time.Now().Unix()-s.Start < int64(p.s.Security.SessionHours)*3600 {
			list = append(list, map[string]any{"id": s.ID[:16], "agent": s.Agent, "ip": s.IP, "seen": s.Seen, "method": s.Method, "current": s == cur})
		}
	}
	send(w, map[string]any{"security": p.s.Security, "sessions": list, "audit": p.last(200), "frozen": p.s.Frozen, "now": time.Now().Unix()})
	return nil
}

func (p *Panel) securitySet(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in Security
	if !read(w, r, &in) {
		return nil
	}
	if in.SessionHours < 1 || in.SessionHours > 720 || in.MaxAttempts < 3 || in.MaxAttempts > 50 || in.BanMinutes < 1 || in.BanMinutes > 10080 || in.ReusePerMin < 2 || in.ReusePerMin > 30 {
		return errors.New("session 1-720 h, attempts 3-50, ban 1-10080 min, reuse 2-30")
	}
	p.s.Security = in
	p.audit("Security settings", "", clientIP(r), "OK")
	p.save()
	return p.security(w, r, s)
}

func (p *Panel) sessionsRevoke(w http.ResponseWriter, r *http.Request, s *Session) error {
	p.s.Sessions = []*Session{s}
	p.audit("Sessions revoked", "", clientIP(r), "OK")
	p.save()
	return p.security(w, r, s)
}

func (p *Panel) sessionRevoke(w http.ResponseWriter, r *http.Request, s *Session) error {
	for _, x := range p.s.Sessions {
		if x.ID[:16] == r.PathValue("id") {
			p.dropSession(x.ID)
			break
		}
	}
	return p.security(w, r, s)
}

// diag does not hold the lock: the probes take seconds.
func (p *Panel) diag(w http.ResponseWriter, r *http.Request) {
	var in struct{ Peer string }
	if !read(w, r, &in) {
		return
	}
	p.mu.Lock()
	s, x := p.session(r), p.find(in.Peer)
	if s == nil || s.Setup || x == nil {
		p.mu.Unlock()
		fail(w, 401, errors.New("peer not found"))
		return
	}
	now, name, ip := time.Now().Unix(), x.Name, x.IP
	age := func(t int64) string {
		if t == 0 {
			return "never"
		}
		return (time.Duration(now-t) * time.Second).String()
	}
	checks := []core.Check{{Name: "Handshake", Path: name + " → entry", Result: age(x.Handshake), OK: now-x.Handshake < onlineFor}}
	exit := "exit"
	if e := p.s.Exit; e != nil {
		exit = e.Name
		var hs int64
		if p.status.Exit != nil {
			hs = p.status.Exit.Handshake
		}
		checks = append(checks, core.Check{Name: "Handshake", Path: exit + " → entry", Result: age(hs), OK: p.tunnelUp})
	}
	wanIP := ""
	if p.s.Exit != nil {
		wanIP = p.s.Exit.Last.WANIP
	}
	p.mu.Unlock()

	var probes []core.Check
	if err := p.call("POST", "/diag", map[string]netip.Addr{"IP": ip}, &probes); err != nil {
		fail(w, 422, err)
		return
	}
	for _, c := range probes {
		c.Path = map[string]string{"peer": "entry → " + name, "exit": "entry → " + exit, "internet": exit + " → internet"}[c.Path]
		checks = append(checks, c)
	}
	if wanIP != "" {
		checks = append(checks, core.Check{Name: "Exit address", Path: exit, Result: wanIP, OK: true})
	}
	send(w, checks)
}

// ---- exit node

func (p *Panel) nodeAPI() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /node/sync", func(w http.ResponseWriter, r *http.Request) {
		var in core.Sync
		if !read(w, r, &in) {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		e := p.s.Exit
		t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if e == nil || subtle.ConstantTimeCompare([]byte(hashToken(t)), []byte(e.Token)) != 1 {
			http.Error(w, "unknown node", 401)
			return
		}
		e.Last, e.Seen = in, time.Now().Unix()
		if q := p.s.Pending; q != nil {
			if in.Failed == q.Rev {
				p.revert(in.Error)
			} else if in.Rev == q.Rev {
				p.verify(q.Rev)
			}
		}
		rep := core.SyncReply{Rev: p.s.Rev, Settings: p.s.Settings, Confirmed: p.s.Pending == nil}
		if q := p.s.Pending; q != nil {
			rep.Rev, rep.Settings = q.Rev, q.Settings
		}
		send(w, rep)
	})
	return m
}

func (p *Panel) nodes(w http.ResponseWriter, _ *http.Request, _ *Session) error {
	entry := p.entryNode()
	entry["clients_port"], entry["tunnel_port"], entry["tunnel_ip"], entry["endpoint"] = p.fixed.ClientsPort, p.fixed.TunnelPort, p.fixed.TunnelA(), p.s.Settings.Endpoint
	exit := p.exitNode()
	if exit != nil {
		exit["tunnel_ip"] = p.fixed.TunnelB()
		exit["nat"] = "off"
		if p.s.Settings.NAT {
			exit["nat"] = p.s.Settings.NATMode
		}
	}
	peers := []any{}
	for _, x := range p.s.Peers {
		peers = append(peers, map[string]string{"id": x.ID, "name": x.Name})
	}
	out := map[string]any{"entry": entry, "exit": exit, "tunnel": p.tunnel(), "peers": peers, "now": time.Now().Unix()}
	if p.join != nil {
		out["join"] = map[string]any{"code": p.join.code, "command": p.join.command, "expires": p.join.expires.Unix()}
	}
	send(w, out)
	return nil
}

func (p *Panel) exitDelete(w http.ResponseWriter, r *http.Request, s *Session) error {
	if p.s.Exit != nil {
		p.audit("Node removed", p.s.Exit.Name, clientIP(r), "OK")
		p.s.Exit, p.tunnelUp = nil, false
		p.save()
		if err := p.push(); err != nil {
			return err
		}
	}
	return p.nodes(w, r, s)
}

func (p *Panel) joinCancel(w http.ResponseWriter, r *http.Request, s *Session) error {
	p.closeJoin()
	return p.nodes(w, r, s)
}

func (p *Panel) joinOpen(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in struct{ Name string }
	if !read(w, r, &in) {
		return nil
	}
	in.Name = strings.TrimSpace(in.Name)
	if !core.ValidName(in.Name) {
		return errors.New("name: 1-40 letters, digits, spaces, dots, dashes")
	}
	if p.s.Exit != nil {
		return errors.New("remove the current exit node first")
	}
	p.closeJoin()
	if err := p.openJoin(in.Name); err != nil {
		return err
	}
	return p.nodes(w, r, s)
}

// ---- local control socket for the blindspot command, root only

func (p *Panel) control() error {
	if err := os.MkdirAll(filepath.Dir(core.CtlSock), 0o700); err != nil {
		return err
	}
	_ = os.Remove(core.CtlSock)
	l, err := net.Listen("unix", core.CtlSock)
	if err != nil {
		return err
	}
	if err := os.Chmod(core.CtlSock, 0o600); err != nil {
		return err
	}
	m := http.NewServeMux()
	locked := func(route string, h func(http.ResponseWriter, *http.Request) error) {
		m.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if err := h(w, r); err != nil {
				fail(w, 422, err)
			}
		})
	}
	locked("POST /reset", func(w http.ResponseWriter, _ *http.Request) error {
		pw := p.s.Admin.Temporary()
		p.s.Sessions, p.bans = nil, map[string]*ban{}
		p.audit("Password reset", "admin", "terminal", "OK")
		p.save()
		send(w, map[string]string{"password": pw})
		return nil
	})
	locked("POST /unfreeze", func(w http.ResponseWriter, _ *http.Request) error {
		p.s.Frozen = false
		if err := p.push(); err != nil {
			return err
		}
		p.audit("All peers enabled", "", "terminal", "OK")
		p.save()
		send(w, map[string]bool{"ok": true})
		return nil
	})
	locked("POST /peers", func(w http.ResponseWriter, r *http.Request) error {
		var in PeerInput
		if !read(w, r, &in) {
			return nil
		}
		if err := p.call("GET", "/status", nil, &p.status); err != nil {
			return err
		}
		x, err := p.addPeer(in)
		if err != nil {
			return err
		}
		p.audit("Peer created", x.Name, "terminal", "OK")
		send(w, map[string]any{"ip": x.IP, "params": p.params()})
		return nil
	})
	locked("POST /join", func(w http.ResponseWriter, r *http.Request) error {
		var in struct{ Name string }
		if !read(w, r, &in) {
			return nil
		}
		if p.s.Exit != nil {
			return errors.New("an exit node is already connected; remove it first")
		}
		if !core.ValidName(in.Name) {
			return errors.New("bad name")
		}
		p.closeJoin()
		if err := p.openJoin(in.Name); err != nil {
			return err
		}
		send(w, map[string]string{"code": p.join.code, "command": p.join.command})
		return nil
	})
	locked("GET /status", func(w http.ResponseWriter, _ *http.Request) error {
		on := 0
		for _, x := range p.s.Peers {
			if x.Status() == "Online" {
				on++
			}
		}
		send(w, map[string]any{"tunnel": p.tunnel(), "exit": p.exitNode(), "error": p.agentErr, "peers": len(p.s.Peers), "online": on, "frozen": p.s.Frozen,
			"panel": fmt.Sprintf("http://%s:%d", p.fixed.ClientsAddr(), p.fixed.PanelPort)})
		return nil
	})
	go func() { log.Printf("control: %v", (&http.Server{Handler: m}).Serve(l)) }()
	return nil
}

// Control calls the running panel from the command line.
func Control(method, path string, in, out any) error {
	p := &Panel{agent: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", core.CtlSock)
	}}}}
	err := p.call(method, path, in, out)
	if err != nil {
		var e struct{ Error string }
		if json.Unmarshal([]byte(err.Error()), &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		if strings.Contains(err.Error(), "not running") {
			return errors.New("panel is not running, or this command needs root")
		}
	}
	return err
}
