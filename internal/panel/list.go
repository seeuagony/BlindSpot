package panel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"blindspot/internal/core"
	"blindspot/internal/direct"
	"blindspot/internal/linux"
)

const listAge = 24 * time.Hour

// listURL is a variable only for the tests.
var listURL = direct.URL

// fetchList downloads the list of Russian networks and hands it to the agent, which
// checks it again. It goes through the exit node first: the source may be blocked
// where the entry server is. The caller holds the lock.
func (p *Panel) fetchList() {
	if p.listBusy {
		return
	}
	p.listBusy, p.listErr, p.listTry = true, "", time.Now()
	dns := core.SplitList(p.settings().DNS)
	go func() {
		err := p.download(dns)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.listBusy = false
		if err != nil {
			p.listErr = err.Error()
			p.audit("Network list", err.Error(), "", "Error")
			return
		}
		_ = p.call("GET", "/status", nil, &p.status)
	}()
}

func (p *Panel) download(dns []string) error {
	src := p.fixed.ClientsAddr()
	tunnel := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || len(dns) == 0 {
			return nil, errors.New("no DNS server")
		}
		if net.ParseIP(host) == nil {
			ips, err := linux.Lookup(core.IfExit, src, dns[0], host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("cannot resolve %s", host)
			}
			host = ips[0].Unmap().String()
		}
		return linux.Dialer(core.IfExit, src).DialContext(ctx, "tcp4", net.JoinHostPort(host, port))
	}
	var err error
	for _, tr := range []*http.Transport{{DialContext: tunnel}, {}} {
		c := &http.Client{Timeout: 30 * time.Second, Transport: tr}
		var text string
		if text, err = get(c, listURL); err != nil {
			continue
		}
		if _, err = direct.Parse(text); err != nil {
			continue
		}
		r, _ := http.NewRequest("PUT", "http://agent/direct", strings.NewReader(text))
		var res *http.Response
		if res, err = p.agent.Do(r); err != nil {
			return errors.New("agent is not running")
		}
		defer res.Body.Close()
		if res.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(res.Body, 500))
			return errors.New(strings.TrimSpace(string(b)))
		}
		return nil
	}
	return fmt.Errorf("cannot download the list: %w", err)
}

func get(c *http.Client, url string) (string, error) {
	r, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", errors.New(r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	return string(b), err
}

func (p *Panel) listUpdate(w http.ResponseWriter, r *http.Request, _ *Session) error {
	p.fetchList()
	return p.network(w, r, nil)
}
