// Package node runs on the exit server. It dials the entry server, keeps the tunnel
// up and pulls its settings through it. It opens no ports.
package node

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"blindspot/internal/core"
	"blindspot/internal/linux"
)

// Join registers this server with the entry server. The TLS key is pinned.
func Join(text string) error {
	code, err := core.ParseJoinCode(text)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			crt, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			h := sha256.Sum256(crt.RawSubjectPublicKeyInfo)
			if !bytes.Equal(h[:], code.Pin) {
				return errors.New("entry server key does not match the pin")
			}
			return nil
		}}}}
	priv := core.NewPrivate()
	pub, err := core.Public(priv)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(core.JoinRequest{Pub: pub})
	r, err := c.Post(fmt.Sprintf("https://%s:%d/join/%s", code.Host, code.Port, code.Token), "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("cannot reach the entry server: %w. The code lives for 10 minutes and works once; TCP %d must be open there", err, code.Port)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 500))
		return fmt.Errorf("join refused: %s", strings.TrimSpace(string(b)))
	}
	var cfg core.NodeConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		return err
	}
	if err := valid(cfg); err != nil {
		return err
	}
	cfg.Private = priv
	if err := os.MkdirAll(core.EtcDir, 0o755); err != nil {
		return err
	}
	return core.WriteJSON(core.NodeFile, cfg, 0o600)
}

func valid(c core.NodeConfig) error {
	host, _, err := net.SplitHostPort(c.Endpoint)
	if err != nil || !core.ValidHost(host) || !core.ValidKey(c.ServerPub) || !core.ValidKey(c.PSK) || !c.TunnelNet.IsValid() || !c.ClientsNet.IsValid() {
		return errors.New("entry server sent a bad configuration")
	}
	return c.Settings.Validate()
}

func wan(s core.Settings) string {
	if s.WAN != "" {
		return s.WAN
	}
	i, _ := linux.DefaultWAN()
	return i
}

func apply(c core.NodeConfig, rules *string) error {
	w := wan(c.Settings)
	if w == "" || !linux.LinkExists(w) {
		return fmt.Errorf("WAN interface %q not found", w)
	}
	if d, _ := linux.DefaultWAN(); d != "" && d != w {
		return fmt.Errorf("internet goes through %s, not %s", d, w)
	}
	if c.Settings.NAT && c.Settings.NATMode == "snat" && !linux.HasAddr(c.Settings.SNATAddr) {
		return fmt.Errorf("SNAT address %s is not assigned to this server", c.Settings.SNATAddr)
	}
	if r := core.RulesExit(c.ClientsNet, c.Settings, w); r != *rules || !linux.HaveRules() {
		if err := linux.LoadRules(r); err != nil {
			return err
		}
		*rules = r
	}
	if err := linux.Sysctl("net/ipv4/ip_forward", "1"); err != nil {
		return err
	}
	l := linux.Link{Name: core.IfExit, Private: c.Private, MTU: c.Settings.MTU, Addr: netip.PrefixFrom(c.B(), c.TunnelNet.Bits()),
		Peers: []linux.Peer{{Pub: c.ServerPub, PSK: c.PSK, Endpoint: linux.Resolve(c.Endpoint), Keepalive: 25, Allowed: []string{c.A().String() + "/32", c.ClientsNet.String()}}}}
	if err := l.Ensure(); err != nil {
		return err
	}
	if err := linux.Route(c.ClientsNet.String(), "dev", core.IfExit); err != nil {
		return err
	}
	linux.Accept("INPUT", "-i", core.IfExit, "-p", "icmp")
	linux.Accept("FORWARD", "-i", core.IfExit, "-o", w)
	linux.Accept("FORWARD", "-i", w, "-o", core.IfExit, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED")
	return nil
}

// Move points this node at another address of the entry server. The rest of the
// settings comes through the tunnel once it is up.
func Move(host string) error {
	var c core.NodeConfig
	if err := core.ReadJSON(core.NodeFile, &c); err != nil {
		return errors.New("this server is not an exit node")
	}
	_, port, err := net.SplitHostPort(c.Endpoint)
	if err != nil || !core.ValidHost(host) {
		return errors.New("give the new IPv4 address or domain of the entry server")
	}
	c.Endpoint, c.Settings.Endpoint = net.JoinHostPort(host, port), host
	return core.WriteJSON(core.NodeFile, c, 0o600)
}

func Teardown() {
	var c core.NodeConfig
	if core.ReadJSON(core.NodeFile, &c) != nil {
		return
	}
	w := wan(c.Settings)
	linux.DeleteLink(core.IfExit)
	_, _ = linux.Run("", "nft", "delete", "table", "inet", "blindspot")
	linux.Unaccept("INPUT", "-i", core.IfExit, "-p", "icmp")
	linux.Unaccept("FORWARD", "-i", core.IfExit, "-o", w)
	linux.Unaccept("FORWARD", "-i", w, "-o", core.IfExit, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED")
}

func internet() bool {
	for _, a := range []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"} {
		if c, err := net.DialTimeout("tcp", a, 2*time.Second); err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func Run() error {
	var good core.NodeConfig
	if err := core.ReadJSON(core.NodeFile, &good); err != nil {
		return err
	}
	cur, rules := good, ""
	if err := apply(cur, &rules); err != nil {
		log.Printf("apply: %v", err)
	}
	client := &http.Client{Timeout: 4 * time.Second}
	var (
		failed    int       // revision that had to be rolled back
		failMsg   string    // why
		tryUntil  time.Time // unconfirmed settings live until then
		lastApply = time.Now()
		pings     []bool // the last hour
		rtt       float64
		online    bool
		lastNet   time.Time
	)
	log.Printf("node ready, entry server %s", cur.Endpoint)
	for {
		if time.Since(lastNet) > 30*time.Second || !tryUntil.IsZero() {
			online, lastNet = internet(), time.Now()
		}
		ms, _, err := linux.Ping(core.IfExit, cur.A(), 56, 1, false)
		if err == nil {
			rtt = ms
		}
		if pings = append(pings, err == nil); len(pings) > 720 {
			pings = pings[1:]
		}
		lost := 0
		for _, ok := range pings {
			if !ok {
				lost++
			}
		}
		w := wan(cur.Settings)
		_, ip := linux.DefaultWAN()
		if cur.Settings.NAT && cur.Settings.NATMode == "snat" {
			ip = cur.Settings.SNATAddr
		}
		rep, err := sync(client, cur, core.Sync{Rev: cur.Rev, Failed: failed, Error: failMsg, Internet: online, RTT: rtt,
			Loss: float64(lost) / float64(len(pings)), WAN: w, WANIP: ip, Sys: linux.System(), Version: core.Version})
		switch {
		case err == nil && !tryUntil.IsZero() && rep.Rev == cur.Rev && rep.Confirmed:
			// The entry server reached the internet through the new settings: keep them.
			good, tryUntil = cur, time.Time{}
			if err := core.WriteJSON(core.NodeFile, good, 0o600); err != nil {
				log.Printf("save: %v", err)
			}
			log.Printf("revision %d confirmed", cur.Rev)
		case err == nil && rep.Rev != cur.Rev && rep.Rev != failed:
			next := cur
			next.Rev, next.Settings = rep.Rev, rep.Settings
			if _, port, e := net.SplitHostPort(cur.Endpoint); e == nil && rep.Settings.Endpoint != "" {
				next.Endpoint = net.JoinHostPort(rep.Settings.Endpoint, port)
			}
			if e := next.Settings.Validate(); e != nil {
				failed, failMsg = rep.Rev, e.Error()
			} else if linux.Resolve(next.Endpoint) == "" {
				failed, failMsg = rep.Rev, "cannot resolve "+rep.Settings.Endpoint
			} else if e := apply(next, &rules); e != nil {
				log.Printf("revision %d refused: %v", rep.Rev, e)
				failed, failMsg = rep.Rev, e.Error()
				_ = apply(cur, &rules)
			} else {
				log.Printf("revision %d applied, waiting for confirmation", rep.Rev)
				cur, tryUntil = next, time.Now().Add(time.Duration(next.Settings.Rollback)*time.Second)
			}
			lastApply = time.Now()
			time.Sleep(time.Second)
			continue
		case !tryUntil.IsZero() && time.Now().After(tryUntil):
			failed, failMsg = cur.Rev, "no confirmation in time"
			log.Printf("revision %d rolled back", cur.Rev)
			cur, tryUntil = good, time.Time{}
			_ = apply(cur, &rules)
		}
		if time.Since(lastApply) > 20*time.Second {
			// Also resolves the endpoint again, so a changed DNS record is picked up.
			if err := apply(cur, &rules); err != nil {
				log.Printf("apply: %v", err)
			}
			lastApply = time.Now()
		}
		time.Sleep(5 * time.Second)
	}
}

func sync(c *http.Client, cfg core.NodeConfig, s core.Sync) (rep core.SyncReply, err error) {
	b, _ := json.Marshal(s)
	r, err := http.NewRequest("POST", fmt.Sprintf("http://%s:%d/node/sync", cfg.A(), cfg.NodePort), bytes.NewReader(b))
	if err != nil {
		return
	}
	r.Header.Set("Authorization", "Bearer "+cfg.Token)
	res, err := c.Do(r)
	if err != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return rep, fmt.Errorf("sync: %s", res.Status)
	}
	return rep, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&rep)
}
