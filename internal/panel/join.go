package panel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"blindspot/internal/core"
)

const joinFor = 10 * time.Minute

type joinServer struct {
	srv     *http.Server
	code    string
	command string
	expires time.Time
}

// openJoin starts a public TLS listener that accepts exactly one exit node.
func (p *Panel) openJoin(name string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "blindspot"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	h := sha256.Sum256(crt.RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(h[:])
	l, err := net.Listen("tcp4", ":"+strconv.Itoa(p.fixed.JoinPort))
	if err != nil {
		return err
	}
	token := core.Token(20)
	base := fmt.Sprintf("https://%s:%d", p.s.Settings.Endpoint, p.fixed.JoinPort)
	j := &joinServer{expires: time.Now().Add(joinFor)}
	j.code = core.JoinCode{Host: p.s.Settings.Endpoint, Port: p.fixed.JoinPort, Pin: h[:], Token: token}.String()
	j.command = fmt.Sprintf(`curl -fsSk --pinnedpubkey "sha256//%s" %s/join/%s | sudo bash`, pin, base, token)

	m := http.NewServeMux()
	m.HandleFunc("GET /join/"+token, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.NewReplacer("@PIN@", pin, "@BASE@", base, "@TOKEN@", token, "@CODE@", j.code).Replace(joinScript))
	})
	m.HandleFunc("GET /bin/"+token+"/{arch}", func(w http.ResponseWriter, r *http.Request) {
		a := r.PathValue("arch")
		if a != "amd64" && a != "arm64" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(core.LibDir, "blindspot-linux-"+a))
	})
	m.HandleFunc("POST /join/"+token, func(w http.ResponseWriter, r *http.Request) {
		var in core.JoinRequest
		if !read(w, r, &in) {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.join != j || p.s.Exit != nil {
			http.Error(w, "this code was already used", 409)
			return
		}
		if !core.ValidKey(in.Pub) {
			http.Error(w, "bad key", 422)
			return
		}
		secret := core.Token(32)
		p.s.Exit = &Exit{Name: name, Pub: in.Pub, PSK: core.NewPSK(), Token: hashToken(secret), Joined: time.Now().Unix()}
		if err := p.push(); err != nil {
			p.s.Exit = nil
			http.Error(w, err.Error(), 500)
			return
		}
		p.audit("Node joined", name, clientIP(r), "OK")
		p.save()
		send(w, core.NodeConfig{ServerPub: p.status.ExitPub, PSK: p.s.Exit.PSK, Endpoint: net.JoinHostPort(p.s.Settings.Endpoint, strconv.Itoa(p.fixed.TunnelPort)),
			TunnelNet: p.fixed.TunnelNet, ClientsNet: p.fixed.ClientsNet, NodePort: p.fixed.NodePort, Token: secret, Rev: p.s.Rev, Settings: p.s.Settings})
		go func() {
			time.Sleep(2 * time.Second)
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.join == j {
				p.closeJoin()
			}
		}()
	})
	j.srv = &http.Server{Handler: m, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 5 * time.Minute, MaxHeaderBytes: 8 << 10,
		ErrorLog:  log.New(discard{}, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	p.join = j
	go func() { _ = j.srv.ServeTLS(l, "", "") }()
	time.AfterFunc(joinFor, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.join == j {
			p.closeJoin()
		}
	})
	if err := p.push(); err != nil {
		p.closeJoin()
		return err
	}
	return nil
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

func (p *Panel) closeJoin() {
	if p.join == nil {
		return
	}
	_ = p.join.srv.Close()
	p.join = nil
	if err := p.push(); err != nil {
		p.agentErr = err.Error()
	}
}

const joinScript = `#!/bin/bash
set -euo pipefail
main() {
  [ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
  command -v apt-get >/dev/null || { echo "Ubuntu or Debian is required" >&2; exit 1; }
  if [ -e /etc/blindspot/node.json ] || [ -e /etc/blindspot/install.json ]; then
    echo "Blindspot is already installed here. Remove it first: blindspot uninstall" >&2; exit 1
  fi
  case "$(uname -m)" in
    x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;;
    *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
  esac
  echo "Installing packages..."
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_SUSPEND=1
  apt="apt-get -qq -o DPkg::Lock::Timeout=300"
  $apt update </dev/null || echo "apt update reported errors, going on" >&2
  $apt install -y wireguard-tools nftables iproute2 iputils-ping ca-certificates </dev/null >/dev/null
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  curl -fsSk --pinnedpubkey "sha256//@PIN@" "@BASE@/bin/@TOKEN@/$arch" -o "$tmp"
  install -m 0755 "$tmp" /usr/local/bin/blindspot
  blindspot join "@CODE@"
}
main
`
