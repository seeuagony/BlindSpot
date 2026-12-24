package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"strings"
	"time"

	"blindspot/internal/agent"
	"blindspot/internal/core"
	"blindspot/internal/linux"
	"blindspot/internal/node"
	"blindspot/internal/panel"
)

// What a new entry server needs to take over: keys, peers and settings.
var backupFiles = []string{core.FixedFile, core.KeysFile, core.PanelState}

func backup(file string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(core.FixedFile); err != nil {
		return errors.New("make the backup on the entry server, where the panel is")
	}
	if file == "" {
		file = "blindspot-" + time.Now().Format("2006-01-02") + ".tgz"
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil { // an old file could be more open
		return err
	}
	z := gzip.NewWriter(f)
	t := tar.NewWriter(z)
	for _, name := range backupFiles {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := t.WriteHeader(&tar.Header{Name: strings.TrimPrefix(name, "/"), Mode: 0o600, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
			return err
		}
		if _, err := t.Write(b); err != nil {
			return err
		}
	}
	for _, c := range []io.Closer{t, z} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	fmt.Printf("Saved to %s\nIt holds the private keys of the VPN: keep it off this server and show it to nobody.\n", file)
	return nil
}

// readBackup takes only the known files out of the archive and never unpacks it.
func readBackup(file string) (map[string][]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, errors.New("this is not a Blindspot backup")
	}
	out := map[string][]byte{}
	for t := tar.NewReader(z); ; {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("the backup is damaged")
		}
		name := path.Clean("/" + h.Name)
		for _, want := range backupFiles {
			if name == want && h.Typeflag == tar.TypeReg {
				if out[name], err = io.ReadAll(io.LimitReader(t, 32<<20)); err != nil {
					return nil, errors.New("the backup is damaged")
				}
			}
		}
	}
	for _, want := range backupFiles {
		if len(out[want]) == 0 {
			return nil, fmt.Errorf("there is no %s in this backup", want)
		}
	}
	return out, nil
}

// restore turns a clean server into the entry server from the backup.
func restore(args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("usage: blindspot restore FILE [--endpoint IP_OR_DOMAIN]")
	}
	for _, x := range []string{core.FixedFile, core.NodeFile} {
		if _, err := os.Stat(x); err == nil {
			return errors.New("Blindspot is already installed here; remove it first: blindspot uninstall")
		}
	}
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	to := fs.String("endpoint", "", "public IP or domain of this server")
	_ = fs.Parse(args[1:])
	files, err := readBackup(args[0])
	if err != nil {
		return err
	}
	var f core.Fixed
	var k agent.Keys
	var st panel.State
	for name, v := range map[string]any{core.FixedFile: &f, core.KeysFile: &k, core.PanelState: &st} {
		if err := json.Unmarshal(files[name], v); err != nil {
			return fmt.Errorf("%s in the backup is damaged: %w", name, err)
		}
	}
	if !core.ValidKey(k.Clients) || !core.ValidKey(k.Exit) {
		return errors.New("the keys in the backup are damaged")
	}

	was := st.Settings.Endpoint
	_, ip := linux.DefaultWAN()
	if a, err := netip.ParseAddr(ip); err != nil || a.IsPrivate() || !a.IsGlobalUnicast() {
		ip = "" // behind NAT the server does not know its public address
	}
	here := *to
	if here == "" {
		here = ip
	}
	_, err = netip.ParseAddr(was)
	domain := err != nil
	switch {
	case *to != "":
		st.Settings.Endpoint = *to
	case domain || linux.HasAddr(was):
		here = was
	case here == "":
		return errors.New("cannot tell the public address of this server, pass it: --endpoint IP_OR_DOMAIN")
	default:
		st.Settings.Endpoint = here
	}
	if f.Endpoint = here; ip != "" {
		f.Endpoint = ip
	}
	// The addresses of the old server mean nothing here.
	if st.Settings.DirectAddr != "" && !linux.HasAddr(st.Settings.DirectAddr) {
		st.Settings.DirectAddr = ""
	}
	// A new revision makes the exit node take the new address.
	st.RevMax++
	st.Rev, st.Pending, st.Sessions = st.RevMax, nil, nil
	if err := st.Settings.Validate(); err != nil {
		return err
	}
	if err := f.Validate(); err != nil {
		return err
	}
	if err := free(f); err != nil {
		return err
	}
	if err := place(f, k, st); err != nil {
		return err
	}
	if err := install("blindspot-agent", "blindspot-panel"); err != nil {
		return err
	}
	if systemd() {
		if _, err := ready(); err != nil {
			return err
		}
	}
	fmt.Printf("Restored: %d peers, keys and settings.\n\n", len(st.Peers))
	now := st.Settings.Endpoint
	if _, err := netip.ParseAddr(now); err != nil {
		fmt.Printf("Point the DNS record of %s to this server", now)
		if ip != "" {
			fmt.Printf(" (%s)", ip)
		}
		fmt.Print(".\nThe exit node follows by itself. On the devices turn the VPN off and on.\n")
	} else if now != was {
		fmt.Printf("1. Exit server:  sudo blindspot node move %s\n2. Each device:  change Endpoint to %s:%d\n", now, now, f.ClientsPort)
	}
	fmt.Println("\nPassword and 2FA are the old ones. Turn the old server off if it still runs.")
	return nil
}

func nodeMove(host string) error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := node.Move(host); err != nil {
		return err
	}
	fmt.Println("Entry server:", host)
	if !systemd() {
		return nil
	}
	if _, err := linux.RunT(time.Minute, "", "systemctl", "restart", "blindspot-node"); err != nil {
		return err
	}
	return waitTunnel()
}
