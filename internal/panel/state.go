// Package panel is the web interface. It runs without root rights.
package panel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"blindspot/internal/core"
)

type Peer struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Pub       string     `json:"pub"`
	PSK       string     `json:"psk"`
	IP        netip.Addr `json:"ip"`
	Created   int64      `json:"created"`
	KeyDate   int64      `json:"key_date"`
	Expires   int64      `json:"expires"`
	Limit     uint64     `json:"limit"`
	Reset     string     `json:"reset"`
	Period    string     `json:"period"`
	Used      uint64     `json:"used"`
	Disabled  bool       `json:"disabled"`
	Suspended bool       `json:"suspended"`
	Handshake int64      `json:"handshake"`
	Endpoint  string     `json:"endpoint"`

	lastRx, lastTx uint64
	ips            []string    // recent source addresses, latest last
	flips          []time.Time // returns to an address seen before
	flagged        time.Time
}

type Exit struct {
	Name   string    `json:"name"`
	Pub    string    `json:"pub"`
	PSK    string    `json:"psk"`
	Token  string    `json:"token"` // SHA-256 of the real one
	Joined int64     `json:"joined"`
	Last   core.Sync `json:"last"`
	Seen   int64     `json:"seen"`
}

type Security struct {
	SessionHours int  `json:"session_hours"`
	MaxAttempts  int  `json:"max_attempts"`
	BanMinutes   int  `json:"ban_minutes"`
	SuspendReuse bool `json:"suspend_reuse"`
	ReusePerMin  int  `json:"reuse_per_min"`
}

type Pending struct {
	Rev      int           `json:"rev"`
	Settings core.Settings `json:"settings"`
	Deadline int64         `json:"deadline"`
}

type State struct {
	Admin    Admin             `json:"admin"`
	Security Security          `json:"security"`
	Rev      int               `json:"rev"`
	RevMax   int               `json:"rev_max"`
	Settings core.Settings     `json:"settings"`
	Pending  *Pending          `json:"pending"`
	Peers    []*Peer           `json:"peers"`
	Exit     *Exit             `json:"exit"`
	Frozen   bool              `json:"frozen"`
	Days     map[string]uint64 `json:"days"`
	Sessions []*Session        `json:"sessions"`
}

type Panel struct {
	fixed core.Fixed
	agent *http.Client

	mu       sync.Mutex
	s        State
	dirty    bool
	savedAt  time.Time
	events   []Event // newest last, the same as in the file
	pushed   string  // the last state the agent accepted
	status   core.AgentStatus
	statusAt time.Time
	agentErr string
	rate     float64
	total    uint64
	tunnelUp bool
	netErr   string
	probing  bool
	probeErr string
	bans     map[string]*ban
	join     *joinServer
	listBusy bool
	listErr  string
	listTry  time.Time
}

func New() (*Panel, error) {
	p := &Panel{bans: map[string]*ban{}}
	if err := core.ReadJSON(core.FixedFile, &p.fixed); err != nil {
		return nil, err
	}
	if err := core.ReadJSON(core.PanelState, &p.s); err != nil {
		return nil, err
	}
	if p.s.Days == nil {
		p.s.Days = map[string]uint64{}
	}
	p.agent = &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", core.AgentSock)
	}}}
	p.events = readAudit()
	return p, nil
}

// InitialState is written once by the installer.
func InitialState(endpoint string) (State, string) {
	var s State
	s.Security = Security{SessionHours: 12, MaxAttempts: 5, BanMinutes: 60, ReusePerMin: 4}
	s.Settings, s.Rev, s.RevMax, s.Days = core.DefaultSettings(endpoint), 1, 1, map[string]uint64{}
	return s, s.Admin.Temporary()
}

func (p *Panel) save() {
	p.dirty, p.savedAt = false, time.Now()
	if err := core.WriteJSON(core.PanelState, &p.s, 0o600); err != nil {
		log.Printf("save: %v", err)
	}
}

func (p *Panel) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, "http://agent"+path, body)
	if err != nil {
		return err
	}
	res, err := p.agent.Do(r)
	if err != nil {
		return errors.New("agent is not running")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2000))
		return errors.New(strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}

func (p *Panel) settings() core.Settings {
	if p.s.Pending != nil {
		return p.s.Pending.Settings
	}
	return p.s.Settings
}

// push sends the wanted state to the agent if it differs from what it already has.
func (p *Panel) push() error {
	d := core.Desired{Peers: []core.WGPeer{}, Settings: p.settings(), JoinOpen: p.join != nil}
	if !p.s.Frozen {
		for _, x := range p.s.Peers {
			if x.Status() != "Disabled" && x.Status() != "Suspended" && x.Status() != "Expired" && x.Status() != "Limited" {
				d.Peers = append(d.Peers, core.WGPeer{Pub: x.Pub, PSK: x.PSK, IP: x.IP})
			}
		}
	}
	if p.s.Exit != nil {
		d.Exit = &core.ExitPeer{Pub: p.s.Exit.Pub, PSK: p.s.Exit.PSK}
	}
	b, _ := json.Marshal(d)
	if string(b) == p.pushed {
		return nil
	}
	if err := p.call("PUT", "/desired", d, nil); err != nil {
		return err
	}
	p.pushed = string(b)
	return nil
}

const onlineFor = 180 // seconds: WireGuard renews handshakes every two minutes

func (x *Peer) Status() string {
	now := time.Now().Unix()
	switch {
	case x.Suspended:
		return "Suspended"
	case x.Disabled:
		return "Disabled"
	case x.Expires > 0 && now >= x.Expires:
		return "Expired"
	case x.Limit > 0 && x.Used >= x.Limit:
		return "Limited"
	case now-x.Handshake < onlineFor:
		return "Online"
	}
	return "Offline"
}

func period(reset string, t time.Time) string {
	switch reset {
	case "weekly":
		y, w := t.ISOWeek()
		return fmt.Sprintf("%d-w%02d", y, w)
	case "monthly":
		return t.Format("2006-01")
	}
	return "all"
}

func (p *Panel) loop() {
	last := time.Now()
	for range time.Tick(5 * time.Second) {
		var st core.AgentStatus
		err := p.call("GET", "/status", nil, &st)
		p.mu.Lock()
		if err != nil {
			p.agentErr, p.pushed = err.Error(), ""
		} else {
			p.agentErr = st.Error
			p.observe(st, time.Since(last))
			last = time.Now()
		}
		p.expirePending()
		if p.agentErr == "" && p.settings().Direct && time.Since(time.Unix(p.status.Direct.Date, 0)) > listAge && time.Since(p.listTry) > time.Hour {
			p.fetchList()
		}
		if err := p.push(); err != nil {
			p.agentErr = err.Error()
		}
		if p.dirty && time.Since(p.savedAt) > time.Minute { // counters only; real changes are saved at once
			p.save()
		}
		p.mu.Unlock()
	}
}

func delta(cur, last uint64) uint64 {
	if cur < last {
		return cur // the interface was created again
	}
	return cur - last
}

func (p *Panel) observe(st core.AgentStatus, dt time.Duration) {
	first := p.statusAt.IsZero()
	p.status, p.statusAt = st, time.Now()
	now := time.Now()
	byPub := map[string]core.PeerStat{}
	for _, x := range st.Peers {
		byPub[x.Pub] = x
	}
	var sum uint64
	for _, x := range p.s.Peers {
		if pr := period(x.Reset, now); pr != x.Period {
			x.Period, x.Used, p.dirty = pr, 0, true
		}
		s, ok := byPub[x.Pub]
		if !ok {
			x.lastRx, x.lastTx = 0, 0
			continue
		}
		if !first { // counters that ran before a panel restart are already in Used
			if d := delta(s.Rx, x.lastRx) + delta(s.Tx, x.lastTx); d > 0 {
				x.Used += d
				sum += d
				p.dirty = true
			}
		}
		x.lastRx, x.lastTx = s.Rx, s.Tx
		if s.Handshake > 0 && s.Handshake != x.Handshake {
			x.Handshake, p.dirty = s.Handshake, true
		}
		if s.Endpoint != "" {
			x.Endpoint = s.Endpoint
			p.watch(x, now)
		}
	}
	if sum > 0 {
		p.s.Days[now.Format("2006-01-02")] += sum
		for d := range p.s.Days {
			if d < now.AddDate(0, 0, -60).Format("2006-01-02") {
				delete(p.s.Days, d)
			}
		}
	}
	if s := dt.Seconds(); s > 1 && !first {
		p.rate = float64(sum) * 8 / s
	}
	up := st.Exit != nil && now.Unix()-st.Exit.Handshake < onlineFor
	if up != p.tunnelUp && p.s.Exit != nil {
		if up {
			p.audit("Tunnel up", p.s.Exit.Name, "", "OK")
		} else if !first {
			p.audit("Tunnel down", p.s.Exit.Name, "", "Error")
		}
	}
	p.tunnelUp = up
}

// watch looks for one key used from two places: the address keeps jumping back to
// one that was already seen. A phone moving from Wi-Fi to LTE changes it only once.
func (p *Panel) watch(x *Peer, now time.Time) {
	host, _, err := net.SplitHostPort(x.Endpoint)
	if err != nil {
		return
	}
	n := len(x.ips)
	if n > 0 && x.ips[n-1] == host {
		return
	}
	for _, old := range x.ips {
		if old == host {
			x.flips = append(x.flips, now)
			break
		}
	}
	if x.ips = append(x.ips, host); len(x.ips) > 6 {
		x.ips = x.ips[1:]
	}
	k := 0
	for _, t := range x.flips {
		if now.Sub(t) < time.Minute {
			x.flips[k] = t
			k++
		}
	}
	x.flips = x.flips[:k]
	if k >= p.s.Security.ReusePerMin && now.Sub(x.flagged) > 10*time.Minute {
		x.flagged = now
		res := "Warning"
		if p.s.Security.SuspendReuse {
			x.Suspended, res = true, "Suspended"
		}
		p.audit("Key reuse", x.Name, host, res)
		p.dirty = true
	}
}

func (p *Panel) expirePending() {
	q := p.s.Pending
	if q == nil {
		return
	}
	if p.s.Exit == nil {
		p.commit()
	} else if time.Now().Unix() > q.Deadline {
		why := p.probeErr
		if why == "" {
			why = "no confirmation from the exit node"
		}
		p.revert(why)
	}
}

// verify runs while the node already works with the pending settings.
func (p *Panel) verify(rev int) {
	if p.probing {
		return
	}
	p.probing = true
	go func() {
		err := p.call("GET", "/probe", nil, nil)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.probing = false
		if p.s.Pending == nil || p.s.Pending.Rev != rev {
			return
		}
		if err != nil {
			p.probeErr = err.Error()
			return
		}
		p.commit()
	}()
}

func (p *Panel) commit() {
	p.s.Settings, p.s.Rev, p.s.Pending, p.netErr = p.s.Pending.Settings, p.s.Pending.Rev, nil, ""
	p.audit("Network settings", "", "", "OK")
	p.save()
}

func (p *Panel) revert(why string) {
	p.s.Pending, p.netErr = nil, why
	p.audit("Network settings", why, "", "Reverted")
	p.save()
	if err := p.push(); err != nil {
		p.agentErr = err.Error()
	}
}

func (p *Panel) nextIP() (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, x := range p.s.Peers {
		used[x.IP] = true
	}
	for a := p.fixed.ClientsAddr().Next(); core.UsableIP(p.fixed, a); a = a.Next() {
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("no free addresses left")
}

type PeerInput struct {
	Name    string `json:"name"`
	Pub     string `json:"pub"`
	PSK     string `json:"psk"`
	IP      string `json:"ip"`
	Expires int64  `json:"expires"`
	Limit   uint64 `json:"limit"`
	Reset   string `json:"reset"`
}

func (p *Panel) addPeer(in PeerInput) (*Peer, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !core.ValidName(in.Name) {
		return nil, errors.New("name: 1-40 letters, digits, spaces, dots, dashes")
	}
	if !core.ValidKey(in.Pub) || !core.ValidKey(in.PSK) {
		return nil, errors.New("bad key")
	}
	if in.Expires < 0 {
		return nil, errors.New("bad expiry date")
	}
	if in.Reset == "" {
		in.Reset = "monthly"
	}
	if in.Reset != "monthly" && in.Reset != "weekly" && in.Reset != "never" {
		return nil, errors.New("bad reset period")
	}
	ip, err := netip.ParseAddr(in.IP)
	if in.IP == "" {
		ip, err = p.nextIP()
	}
	if err != nil {
		return nil, err
	}
	if !core.UsableIP(p.fixed, ip) {
		return nil, errors.New("address is outside the clients subnet")
	}
	for _, x := range p.s.Peers {
		if x.IP == ip || x.Pub == in.Pub || strings.EqualFold(x.Name, in.Name) {
			return nil, errors.New("name, address or key is already used")
		}
	}
	now := time.Now()
	x := &Peer{ID: core.Token(6), Name: in.Name, Pub: in.Pub, PSK: in.PSK, IP: ip, Created: now.Unix(), KeyDate: now.Unix(),
		Expires: in.Expires, Limit: in.Limit, Reset: in.Reset, Period: period(in.Reset, now)}
	p.s.Peers = append(p.s.Peers, x)
	sort.Slice(p.s.Peers, func(i, j int) bool { return p.s.Peers[i].IP.Less(p.s.Peers[j].IP) })
	if err := p.push(); err != nil {
		p.drop(x.ID)
		return nil, err
	}
	p.save()
	return x, nil
}

func (p *Panel) find(id string) *Peer {
	for _, x := range p.s.Peers {
		if x.ID == id {
			return x
		}
	}
	return nil
}

func (p *Panel) drop(id string) {
	for i, x := range p.s.Peers {
		if x.ID == id {
			p.s.Peers = append(p.s.Peers[:i:i], p.s.Peers[i+1:]...)
			return
		}
	}
}

// ---- audit

type Event struct {
	Time    int64  `json:"time"`
	Event   string `json:"event"`
	Subject string `json:"subject"`
	Source  string `json:"source"`
	Result  string `json:"result"`
}

func (p *Panel) audit(event, subject, source, result string) {
	e := Event{time.Now().Unix(), event, subject, source, result}
	if p.events = append(p.events, e); len(p.events) > 2*keepEvents {
		p.events = append([]Event{}, p.events[len(p.events)-keepEvents:]...)
	}
	b, _ := json.Marshal(e)
	if st, err := os.Stat(core.AuditFile); err == nil && st.Size() > 2<<20 {
		_ = os.Rename(core.AuditFile, core.AuditFile+".1")
	}
	f, err := os.OpenFile(core.AuditFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("audit: %v", err)
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

const keepEvents = 500

// last returns the newest events first.
func (p *Panel) last(n int) []Event {
	out := []Event{}
	for i := len(p.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, p.events[i])
	}
	return out
}

func readAudit() []Event {
	out := []Event{}
	for _, name := range []string{core.AuditFile + ".1", core.AuditFile} {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				out = append(out, e)
			}
		}
		f.Close()
	}
	if len(out) > keepEvents {
		out = out[len(out)-keepEvents:]
	}
	return out
}
