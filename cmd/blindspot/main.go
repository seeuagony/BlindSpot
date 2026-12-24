// blindspot is the panel, the root agent, the exit node and the command line in one binary.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"blindspot/internal/agent"
	"blindspot/internal/core"
	"blindspot/internal/linux"
	"blindspot/internal/node"
	"blindspot/internal/panel"
)

const usage = `Blindspot %s

  blindspot status              tunnel, exit node and peers
  blindspot admin reset         new one-time password, 2FA is set up again
  blindspot peer add NAME       create a peer and print its QR code
  blindspot node add NAME       print the code that connects an exit node
  blindspot node move HOST      on the exit server: the entry server has a new address
  blindspot backup [FILE]       save keys, peers and settings of the entry server
  blindspot restore FILE        make a clean server the entry server from that file
  blindspot unfreeze            enable peers again after "Disable all"
  blindspot uninstall           remove Blindspot from this server
`

func main() {
	a := os.Args[1:]
	arg := func(i int) string {
		if i < len(a) {
			return a[i]
		}
		return ""
	}
	var err error
	switch arg(0) {
	case "agent":
		err = agent.Run()
	case "panel":
		var p *panel.Panel
		if p, err = panel.New(); err == nil {
			err = p.Run()
		}
	case "node":
		if arg(1) == "add" {
			err = nodeAdd(arg(2))
		} else if arg(1) == "move" {
			err = nodeMove(arg(2))
		} else {
			err = node.Run()
		}
	case "init":
		err = initServer(a[1:])
	case "join":
		err = join(strings.Join(a[1:], ""))
	case "backup":
		err = backup(arg(1))
	case "restore":
		err = restore(a[1:])
	case "status":
		err = status()
	case "admin":
		if arg(1) != "reset" {
			err = errors.New("usage: blindspot admin reset")
			break
		}
		var r struct{ Password string }
		if err = panel.Control("POST", "/reset", nil, &r); err == nil {
			fmt.Println("One-time password:", r.Password)
		}
	case "peer":
		if arg(1) != "add" || arg(2) == "" {
			err = errors.New("usage: blindspot peer add NAME")
			break
		}
		err = peerAdd(arg(2))
	case "unfreeze":
		if err = panel.Control("POST", "/unfreeze", nil, nil); err == nil {
			fmt.Println("Peers are enabled again.")
		}
	case "uninstall":
		err = uninstall()
	case "version":
		fmt.Println(core.Version)
	default:
		fmt.Printf(usage, core.Version)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "blindspot:", err)
		os.Exit(1)
	}
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	return nil
}

const hardening = `NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
`

var units = map[string]string{
	"blindspot-agent": `[Unit]
Description=Blindspot agent (root)
After=network-online.target nftables.service docker.service ufw.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/blindspot agent
Restart=always
RestartSec=3
KillMode=process
RuntimeDirectory=blindspot-agent wireguard
RuntimeDirectoryPreserve=yes
StateDirectory=blindspot-agent
StateDirectoryMode=0700
ReadWritePaths=/run
` + hardening + `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SYS_MODULE

[Install]
WantedBy=multi-user.target
`,
	"blindspot-panel": `[Unit]
Description=Blindspot panel
After=blindspot-agent.service
Wants=blindspot-agent.service

[Service]
ExecStart=/usr/local/bin/blindspot panel
User=blindspot
Group=blindspot
Restart=always
RestartSec=3
RuntimeDirectory=blindspot-panel
RuntimeDirectoryMode=0700
StateDirectory=blindspot
StateDirectoryMode=0700
UMask=0077
` + hardening + `CapabilityBoundingSet=
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectProc=invisible
PrivateDevices=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
`,
	"blindspot-node": `[Unit]
Description=Blindspot exit node
After=network-online.target nftables.service docker.service ufw.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/blindspot node
Restart=always
RestartSec=3
KillMode=process
RuntimeDirectory=wireguard
RuntimeDirectoryPreserve=yes
ReadWritePaths=/etc/blindspot /run
` + hardening + `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_FOWNER CAP_SYS_MODULE

[Install]
WantedBy=multi-user.target
`,
}

func systemd() bool { _, err := os.Stat("/run/systemd/system"); return err == nil }

func install(names ...string) error {
	if !systemd() {
		return nil
	}
	for _, n := range names {
		if err := os.WriteFile("/etc/systemd/system/"+n+".service", []byte(units[n]), 0o644); err != nil {
			return err
		}
	}
	if _, err := linux.Run("", "systemctl", "daemon-reload"); err != nil {
		return err
	}
	for _, n := range names {
		if _, err := linux.RunT(time.Minute, "", "systemctl", "enable", n); err != nil {
			return err
		}
		if _, err := linux.RunT(time.Minute, "", "systemctl", "restart", n); err != nil {
			return err
		}
	}
	return nil
}

func initServer(args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(core.NodeFile); err == nil {
		return errors.New("this server is an exit node; the panel belongs on the entry server")
	}
	if _, err := os.Stat(core.FixedFile); err == nil {
		var f core.Fixed
		if err := core.ReadJSON(core.FixedFile, &f); err != nil {
			return err
		}
		if err := install("blindspot-agent", "blindspot-panel"); err != nil || !systemd() {
			return err
		}
		return welcome(f, "admin")
	}
	f := core.DefaultFixed()
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	fs.StringVar(&f.Endpoint, "endpoint", "", "public IP or domain of this server")
	cn := fs.String("clients-net", f.ClientsNet.String(), "clients subnet")
	tn := fs.String("tunnel-net", f.TunnelNet.String(), "tunnel subnet")
	fs.IntVar(&f.ClientsPort, "clients-port", f.ClientsPort, "UDP port for peers")
	fs.IntVar(&f.TunnelPort, "tunnel-port", f.TunnelPort, "UDP port for the exit node")
	fs.IntVar(&f.PanelPort, "panel-port", f.PanelPort, "panel port, inside the VPN only")
	fs.IntVar(&f.JoinPort, "join-port", f.JoinPort, "TCP port, open only while a node is joining")
	fs.IntVar(&f.Table, "table", f.Table, "routing table")
	first := fs.String("peer", "admin", "name of the first peer")
	_ = fs.Parse(args)
	var err error
	if f.ClientsNet, err = netip.ParsePrefix(*cn); err != nil {
		return err
	}
	if f.TunnelNet, err = netip.ParsePrefix(*tn); err != nil {
		return err
	}
	if f.Endpoint == "" {
		_, ip := linux.DefaultWAN()
		a, err := netip.ParseAddr(ip)
		if err != nil || a.IsPrivate() || !a.IsGlobalUnicast() {
			return errors.New("cannot tell the public address of this server, pass it: --endpoint IP_OR_DOMAIN")
		}
		f.Endpoint = ip
	}
	if err := f.Validate(); err != nil {
		return err
	}
	if err := free(f); err != nil {
		return err
	}

	st, pw := panel.InitialState(f.Endpoint)
	if err := place(f, agent.Keys{Clients: core.NewPrivate(), Exit: core.NewPrivate()}, st); err != nil {
		return err
	}
	if err := install("blindspot-agent", "blindspot-panel"); err != nil {
		return err
	}
	if !systemd() {
		fmt.Println("One-time password:", pw)
		return nil
	}
	return welcome(f, *first)
}

// place creates the user and the files of an entry server.
func place(f core.Fixed, k agent.Keys, st panel.State) error {
	u, err := user.Lookup("blindspot")
	if err != nil {
		if _, err := linux.Run("", "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "blindspot"); err != nil {
			return err
		}
		if u, err = user.Lookup("blindspot"); err != nil {
			return err
		}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for dir, own := range map[string]int{core.EtcDir: 0, filepath.Dir(core.AgentState): 0, filepath.Dir(core.PanelState): uid} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if own != 0 {
			if err := os.Chown(dir, uid, gid); err != nil {
				return err
			}
		}
	}
	if err := os.Chmod(core.EtcDir, 0o755); err != nil {
		return err
	}
	if err := core.WriteJSON(core.PanelState, st, 0o600); err != nil {
		return err
	}
	if err := os.Chown(core.PanelState, uid, gid); err != nil {
		return err
	}
	if err := core.WriteJSON(core.KeysFile, k, 0o600); err != nil {
		return err
	}
	// Last: its presence means the install is complete.
	return core.WriteJSON(core.FixedFile, f, 0o644)
}

// ready waits until the panel and the agent work and returns the number of peers.
func ready() (int, error) {
	fmt.Println("Starting...")
	var r struct {
		Peers int
		Error string
	}
	for i := 0; ; i++ {
		err := panel.Control("GET", "/status", nil, &r)
		if err == nil && (r.Error == "" || i > 20) {
			break
		}
		if i > 60 {
			return 0, errors.New("the panel did not start, see: journalctl -u blindspot-agent -u blindspot-panel")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if r.Error != "" {
		return 0, fmt.Errorf("the agent reports: %s", r.Error)
	}
	return r.Peers, nil
}

// welcome waits for the panel. While there are no peers it creates the first one and
// a one-time password, so an interrupted install can simply be started again.
func welcome(f core.Fixed, name string) error {
	peers, err := ready()
	if err != nil {
		return err
	}
	if peers > 0 {
		fmt.Println("Updated. Settings and keys are kept.")
		return nil
	}
	if err := peerAdd(name); err != nil {
		return err
	}
	var p struct{ Password string }
	if err := panel.Control("POST", "/reset", nil, &p); err != nil {
		return err
	}
	fmt.Printf(`
1. Scan the code with the WireGuard app and connect.
2. Open       http://%s:%d
3. Password   %s   (works once, you will set your own)

Exit node:    Nodes > Add node in the panel, or: blindspot node add NAME
Open in the provider's firewall, if there is one: UDP %d, UDP %d, TCP %d.
`, f.ClientsAddr(), f.PanelPort, p.Password, f.ClientsPort, f.TunnelPort, f.JoinPort)
	return nil
}

// free makes sure the new subnets, ports and routing table do not touch anything
// that already runs on this server.
func free(f core.Fixed) error {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Name == core.IfClients || i.Name == core.IfExit {
			return fmt.Errorf("interface %s already exists", i.Name)
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && (p.Masked().Overlaps(f.ClientsNet) || p.Masked().Overlaps(f.TunnelNet)) {
				return fmt.Errorf("subnet %s is used by %s; choose another with --clients-net or --tunnel-net", p.Masked(), i.Name)
			}
		}
	}
	for _, p := range []int{f.ClientsPort, f.TunnelPort} {
		c, err := net.ListenPacket("udp4", ":"+strconv.Itoa(p))
		if err != nil {
			return fmt.Errorf("UDP port %d is busy", p)
		}
		c.Close()
	}
	l, err := net.Listen("tcp4", ":"+strconv.Itoa(f.JoinPort))
	if err != nil {
		return fmt.Errorf("TCP port %d is busy; choose another with --join-port", f.JoinPort)
	}
	l.Close()
	if out, _ := linux.Run("", "ip", "-4", "route", "show", "table", strconv.Itoa(f.Table)); strings.TrimSpace(out) != "" {
		return fmt.Errorf("routing table %d is not empty; choose another with --table", f.Table)
	}
	return nil
}

func peerAdd(name string) error {
	priv := core.NewPrivate()
	pub, err := core.Public(priv)
	if err != nil {
		return err
	}
	in := panel.PeerInput{Name: name, Pub: pub, PSK: core.NewPSK()}
	var r struct {
		IP     string
		Params struct {
			Server, Endpoint, DNS string
			MTU, Keepalive        int
			AllowedIPs            string `json:"allowed_ips"`
		}
	}
	if err := panel.Control("POST", "/peers", in, &r); err != nil {
		return err
	}
	p := r.Params
	dns := ""
	if p.DNS != "" {
		dns = "DNS = " + p.DNS + "\n"
	}
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\n%sMTU = %d\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n",
		priv, r.IP, dns, p.MTU, p.Server, in.PSK, p.Endpoint, p.AllowedIPs, p.Keepalive)
	fmt.Println(conf)
	if _, err := exec.LookPath("qrencode"); err == nil {
		c := exec.Command("qrencode", "-t", "ansiutf8", "-m", "2")
		c.Stdin, c.Stdout, c.Stderr = strings.NewReader(conf), os.Stdout, os.Stderr
		_ = c.Run()
	}
	return nil
}

func nodeAdd(name string) error {
	if name == "" {
		return errors.New("usage: blindspot node add NAME")
	}
	var r struct{ Code, Command string }
	if err := panel.Control("POST", "/join", map[string]string{"name": name}, &r); err != nil {
		return err
	}
	fmt.Printf("Works once, for 10 minutes.\n\nCode for ./install.sh on the exit server:\n\n%s\n\nOr one command instead:\n\n%s\n", r.Code, r.Command)
	return nil
}

func join(code string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(core.FixedFile); err == nil {
		return errors.New("the panel runs on this server; the node belongs on the exit server")
	}
	if _, err := os.Stat(core.NodeFile); err == nil {
		if code != "" {
			return errors.New("this server already is an exit node; to connect it again run `blindspot uninstall` first")
		}
		if err := install("blindspot-node"); err != nil {
			return err
		}
		fmt.Println("Updated. Settings and keys are kept.")
		return nil
	}
	if err := node.Join(code); err != nil {
		return err
	}
	if err := install("blindspot-node"); err != nil {
		return err
	}
	fmt.Println("Exit node installed.")
	if !systemd() {
		return nil
	}
	return waitTunnel()
}

func waitTunnel() error {
	for i := 0; i < 20; i++ {
		time.Sleep(time.Second)
		if _, peers, err := linux.Dump(core.IfExit); err == nil && len(peers) > 0 && peers[0].Handshake > 0 {
			fmt.Println("Tunnel is up.")
			return nil
		}
	}
	return errors.New("no handshake yet: check that the tunnel UDP port is open on the entry server, then `journalctl -u blindspot-node`")
}

func status() error {
	if _, err := os.Stat(core.NodeFile); err == nil {
		_, ps, err := linux.Dump(core.IfExit)
		if err != nil || len(ps) == 0 {
			return errors.New("tunnel is down")
		}
		fmt.Printf("Exit node\nEntry      %s\nHandshake  %s\n", ps[0].Endpoint, ago(ps[0].Handshake))
		return nil
	}
	var r struct {
		Tunnel struct {
			Up, Joined bool
			Handshake  int64
			RTT        float64
			Error      string
		}
		Exit          *struct{ Name, IP string }
		Peers, Online int
		Frozen        bool
		Panel         string
	}
	if err := panel.Control("GET", "/status", nil, &r); err != nil {
		return err
	}
	fmt.Println("Panel      " + r.Panel)
	if r.Exit == nil {
		fmt.Println("Tunnel     no exit node")
	} else {
		fmt.Printf("Tunnel     %s, handshake %s, %.0f ms\nExit       %s %s\n", map[bool]string{true: "up", false: "DOWN"}[r.Tunnel.Up], ago(r.Tunnel.Handshake), r.Tunnel.RTT, r.Exit.Name, r.Exit.IP)
	}
	fmt.Printf("Peers      %d, online %d\n", r.Peers, r.Online)
	if r.Frozen {
		fmt.Println("All peers are disabled, run: blindspot unfreeze")
	}
	if r.Tunnel.Error != "" {
		fmt.Println("Error      " + r.Tunnel.Error)
	}
	return nil
}

func ago(t int64) string {
	if t == 0 {
		return "never"
	}
	return time.Since(time.Unix(t, 0)).Round(time.Second).String() + " ago"
}

func uninstall() error {
	if err := needRoot(); err != nil {
		return err
	}
	fmt.Print("This deletes the tunnel, all peers and keys on this server. Type yes: ")
	var s string
	if _, _ = fmt.Scanln(&s); s != "yes" {
		return errors.New("cancelled")
	}
	for n := range units {
		_, _ = linux.RunT(time.Minute, "", "systemctl", "disable", "--now", n)
		_ = os.Remove("/etc/systemd/system/" + n + ".service")
	}
	_, _ = linux.Run("", "systemctl", "daemon-reload")
	agent.Teardown()
	node.Teardown()
	for _, d := range []string{core.EtcDir, "/var/lib/blindspot", "/var/lib/blindspot-agent", "/run/blindspot-agent", "/run/blindspot-panel", core.LibDir} {
		_ = os.RemoveAll(d)
	}
	_, _ = linux.Run("", "userdel", "blindspot")
	_ = os.Remove("/usr/local/bin/blindspot")
	fmt.Println("Removed.")
	return nil
}
