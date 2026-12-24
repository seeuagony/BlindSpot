package agent

import (
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"time"

	"blindspot/internal/core"
	"blindspot/internal/direct"
	"blindspot/internal/linux"
)

const (
	directPref  = 10186 // before rulePref
	resolveEach = 5 * time.Minute
	keepAddr    = 24 * time.Hour // sites rotate their addresses
)

// loadList takes the downloaded list, or the one inside the binary if it is newer.
func (a *Agent) loadList() {
	a.list = direct.Builtin()
	b, err := os.ReadFile(direct.File)
	if err != nil {
		return
	}
	if l, err := direct.Parse(string(b)); err != nil {
		log.Printf("%s: %v", direct.File, err)
	} else if l.Date >= a.list.Date {
		a.list = l
	}
}

func (a *Agent) putList(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	l, err := direct.Parse(string(b))
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	l.Date = time.Now().Unix()
	if err := os.WriteFile(direct.File+".new", []byte(l.Text()), 0o600); err == nil {
		err = os.Rename(direct.File+".new", direct.File)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.mu.Lock()
	a.list = l
	a.mu.Unlock()
	a.apply()
	w.WriteHeader(204)
}

// split turns the exceptions into networks and domains.
func split(s string) (nets, names []string) {
	for _, x := range direct.Split(s) {
		if n, name, err := direct.Item(x); err == nil && n != "" {
			nets = append(nets, n)
		} else if err == nil {
			names = append(names, name)
		}
	}
	return
}

// directRules returns nil while direct access is off or the server is not ready for
// it: then everything goes through the exit node.
func (a *Agent) directRules() *core.DirectRules {
	s := a.want.Settings
	if !s.Direct {
		return nil
	}
	wan, _ := linux.DefaultWAN()
	if wan == "" || wan == core.IfExit || wan == core.IfClients || (s.DirectAddr != "" && !linux.HasAddr(s.DirectAddr)) {
		return nil
	}
	with := func(list string) []string {
		nets, names := split(list)
		for _, n := range names {
			for ip := range a.addrs[n] {
				nets = append(nets, ip+"/32")
			}
		}
		sort.Strings(nets)
		return slices.Compact(nets)
	}
	return &core.DirectRules{WAN: wan, Nets: append(with(s.DirectAdd), a.list.Nets...), Skip: with(s.DirectSkip)}
}

// resolve keeps the addresses of domains from the exceptions up to date.
func (a *Agent) resolve() {
	last := map[string]time.Time{}
	for {
		select {
		case <-a.kick:
		case <-time.After(30 * time.Second):
		}
		a.mu.Lock()
		s := a.want.Settings
		a.mu.Unlock()
		dns := core.SplitList(s.DNS)
		if !s.Direct || len(dns) == 0 {
			continue
		}
		_, add := split(s.DirectAdd)
		_, skip := split(s.DirectSkip)
		names := append(add, skip...)
		changed := false
		for _, n := range names {
			if time.Since(last[n]) < resolveEach {
				continue
			}
			ips, err := linux.Lookup(core.IfExit, a.fixed.ClientsAddr(), dns[0], n)
			if err != nil {
				continue // the old addresses stay
			}
			last[n] = time.Now()
			// Browsers go to www as often as to the bare name.
			more, _ := linux.Lookup(core.IfExit, a.fixed.ClientsAddr(), dns[0], "www."+n)
			a.mu.Lock()
			if a.addrs[n] == nil {
				a.addrs[n] = map[string]time.Time{}
			}
			for _, ip := range append(ips, more...) {
				if p, _, err := direct.Item(ip.Unmap().String()); err == nil && p != "" {
					if _, ok := a.addrs[n][ip.Unmap().String()]; !ok {
						changed = true
					}
					a.addrs[n][ip.Unmap().String()] = time.Now()
				}
			}
			for ip, t := range a.addrs[n] {
				if time.Since(t) > keepAddr {
					delete(a.addrs[n], ip)
					changed = true
				}
			}
			a.mu.Unlock()
		}
		a.mu.Lock()
		for n := range a.addrs {
			if !slices.Contains(names, n) {
				delete(a.addrs, n)
				delete(last, n)
			}
		}
		a.mu.Unlock()
		if changed {
			a.apply()
		}
	}
}

func directAccepts(wan string) [][]string {
	return [][]string{
		{"FORWARD", "-i", core.IfClients, "-o", wan},
		{"FORWARD", "-i", wan, "-o", core.IfClients, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"},
	}
}
