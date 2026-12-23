package panel

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"blindspot/internal/core"
)

type Admin struct {
	Salt     []byte `json:"salt"`
	Hash     []byte `json:"hash"`
	Iter     int    `json:"iter"`
	Setup    bool   `json:"setup"` // the password came from the terminal
	TOTP     string `json:"totp"`
	LastCode int64  `json:"last_code"`
	NewTOTP  string `json:"new_totp"`
}

const iterations = 600_000

func pbkdf2(pw, salt []byte, iter, n int, h func() hash.Hash) []byte {
	m := hmac.New(h, pw)
	var out []byte
	for i := uint32(1); len(out) < n; i++ {
		m.Reset()
		m.Write(salt)
		_ = binary.Write(m, binary.BigEndian, i)
		u := m.Sum(nil)
		t := append([]byte{}, u...)
		for j := 1; j < iter; j++ {
			m.Reset()
			m.Write(u)
			u = m.Sum(u[:0])
			for k := range t {
				t[k] ^= u[k]
			}
		}
		out = append(out, t...)
	}
	return out[:n]
}

func (a *Admin) SetPassword(pw string) {
	a.Salt, a.Iter = core.RandBytes(16), iterations
	a.Hash = pbkdf2([]byte(pw), a.Salt, a.Iter, 32, sha256.New)
}

func (a Admin) Check(pw string) bool {
	return a.Iter > 0 && subtle.ConstantTimeCompare(pbkdf2([]byte(pw), a.Salt, a.Iter, 32, sha256.New), a.Hash) == 1
}

// Temporary sets a random password that only opens the setup screen.
func (a *Admin) Temporary() string {
	const abc = "abcdefghijkmnpqrstuvwxyz23456789"
	var b strings.Builder
	for i, x := range core.RandBytes(20) {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(abc[int(x)%len(abc)])
	}
	*a = Admin{Setup: true}
	a.SetPassword(b.String())
	return b.String()
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totp(secret string, step int64) string {
	k, _ := b32.DecodeString(secret)
	m := hmac.New(sha1.New, k)
	_ = binary.Write(m, binary.BigEndian, step)
	s := m.Sum(nil)
	o := s[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1_000_000)
}

// checkCode returns the matched time step, or 0. A step works only once.
func checkCode(secret, code string, last int64) int64 {
	now := time.Now().Unix() / 30
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	for s := now - 1; s <= now+1; s++ {
		if s > last && subtle.ConstantTimeCompare([]byte(totp(secret, s)), []byte(code)) == 1 {
			return s
		}
	}
	return 0
}

type Session struct {
	ID     string `json:"id"` // SHA-256 of the cookie
	Agent  string `json:"agent"`
	IP     string `json:"ip"`
	Start  int64  `json:"start"`
	Seen   int64  `json:"seen"`
	Method string `json:"method"`
	Setup  bool   `json:"setup"`
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

type ban struct {
	fails int
	last  time.Time
	until time.Time
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

const cookie = "blindspot"

func (p *Panel) session(r *http.Request) *Session {
	c, err := r.Cookie(cookie)
	if err != nil || len(c.Value) != 64 {
		return nil
	}
	id, now := hashToken(c.Value), time.Now().Unix()
	for _, s := range p.s.Sessions {
		if s.ID == id && now-s.Start < int64(p.s.Security.SessionHours)*3600 {
			if now-s.Seen > 30 {
				s.Seen, p.dirty = now, true
			}
			return s
		}
	}
	return nil
}

func (p *Panel) newSession(w http.ResponseWriter, r *http.Request, method string, setup bool) {
	t, now := core.Token(32), time.Now().Unix()
	keep := p.s.Sessions[:0]
	for _, s := range p.s.Sessions {
		if now-s.Start < int64(p.s.Security.SessionHours)*3600 && !s.Setup {
			keep = append(keep, s)
		}
	}
	p.s.Sessions = append(keep, &Session{ID: hashToken(t), Agent: browser(r.UserAgent()), IP: clientIP(r), Start: now, Seen: now, Method: method, Setup: setup})
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: p.s.Security.SessionHours * 3600})
}

func browser(ua string) string {
	pick := func(def string, kv ...string) string {
		for i := 0; i < len(kv); i += 2 {
			if strings.Contains(ua, kv[i]) {
				return kv[i+1]
			}
		}
		return def
	}
	return pick("Browser", "Edg/", "Edge", "OPR/", "Opera", "YaBrowser", "Yandex", "Firefox/", "Firefox", "FxiOS", "Firefox", "CriOS", "Chrome", "Chrome/", "Chrome", "Safari/", "Safari") + ", " +
		pick("unknown", "iPhone", "iPhone", "iPad", "iPad", "Android", "Android", "Windows", "Windows", "Mac OS", "macOS", "Linux", "Linux")
}

var errLogin = errors.New("wrong password or code")

func (p *Panel) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password, Code string }
	if !read(w, r, &in) {
		return
	}
	ip := clientIP(r)
	p.mu.Lock()
	b := p.bans[ip]
	if b == nil || time.Since(b.last) > time.Duration(p.s.Security.BanMinutes)*time.Minute && time.Now().After(b.until) {
		if len(p.bans) > 5000 {
			p.bans = map[string]*ban{}
		}
		b = &ban{}
		p.bans[ip] = b
	}
	if left := time.Until(b.until); left > 0 {
		p.mu.Unlock()
		fail(w, 429, fmt.Errorf("too many attempts, try again in %d min", int(left.Minutes())+1))
		return
	}
	// Count the attempt before the slow hash, so parallel requests cannot slip through.
	b.fails++
	b.last = time.Now()
	adm := p.s.Admin
	p.mu.Unlock()

	ok := adm.Check(in.Password)

	p.mu.Lock()
	defer p.mu.Unlock()
	var step int64
	if ok && !adm.Setup {
		step = checkCode(p.s.Admin.TOTP, in.Code, p.s.Admin.LastCode)
		ok = step > 0
	}
	if !ok {
		res := "Denied"
		if b.fails >= p.s.Security.MaxAttempts {
			b.until, b.fails, res = time.Now().Add(time.Duration(p.s.Security.BanMinutes)*time.Minute), 0, "Banned"
		}
		p.audit("Sign in", "admin", ip, res)
		fail(w, 401, errLogin)
		return
	}
	delete(p.bans, ip)
	if step > 0 {
		p.s.Admin.LastCode = step
	}
	p.newSession(w, r, map[bool]string{true: "Setup", false: "Password + 2FA"}[adm.Setup], adm.Setup)
	p.audit("Sign in", "admin", ip, "OK")
	p.save()
	send(w, map[string]any{"setup": adm.Setup})
}

func (p *Panel) logout(w http.ResponseWriter, r *http.Request, s *Session) error {
	p.dropSession(s.ID)
	http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1})
	return nil
}

func (p *Panel) dropSession(id string) {
	keep := []*Session{}
	for _, s := range p.s.Sessions {
		if s.ID != id {
			keep = append(keep, s)
		}
	}
	p.s.Sessions = keep
	p.save()
}

func (p *Panel) setupGet(w http.ResponseWriter, _ *http.Request, _ *Session) error {
	if p.s.Admin.NewTOTP == "" {
		p.s.Admin.NewTOTP = b32.EncodeToString(core.RandBytes(20))
		p.save()
	}
	t := p.s.Admin.NewTOTP
	send(w, map[string]string{"secret": t, "uri": "otpauth://totp/" + url.PathEscape("Blindspot:admin") + "?secret=" + t + "&issuer=" + url.PathEscape("Blindspot")})
	return nil
}

func (p *Panel) setupPost(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in struct{ Password, Code string }
	if !read(w, r, &in) {
		return nil
	}
	if n := utf8.RuneCountInString(in.Password); n < 10 || n > 200 {
		return errors.New("password must be at least 10 characters")
	}
	if p.s.Admin.NewTOTP == "" {
		return errors.New("scan the code first")
	}
	step := checkCode(p.s.Admin.NewTOTP, in.Code, 0)
	if step == 0 {
		return errors.New("wrong 2FA code")
	}
	a := Admin{TOTP: p.s.Admin.NewTOTP, LastCode: step}
	a.SetPassword(in.Password)
	p.s.Admin, p.s.Sessions = a, nil
	p.newSession(w, r, "Password + 2FA", false)
	p.audit("Password changed", "admin", clientIP(r), "OK")
	p.save()
	send(w, map[string]bool{"ok": true})
	return nil
}
