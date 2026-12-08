// Every case in the kit's test vectors (testdata/test-vectors.json), as the spec
// requires of any client, then tokens signed here for the edges, then the client against
// a scripted server.
package signet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var kit struct {
	PublicKey struct{ Hex string } `json:"public_key"`
	Expect    struct{ Product, Instance string }
	Tokens    []struct {
		Name, Token, Error string
		Valid              bool
	}
	ValidateResponses []struct {
		Name       string
		StatusCode *int `json:"status_code"`
		Body       any
		Action     string
	} `json:"validate_responses"`
}

func TestMain(m *testing.M) {
	b, err := os.ReadFile("testdata/test-vectors.json")
	if err == nil {
		err = json.Unmarshal(b, &kit)
	}
	if err != nil {
		panic("the kit's test vectors: " + err.Error())
	}
	os.Exit(m.Run())
}

func token(name string) string {
	for _, c := range kit.Tokens {
		if c.Name == name {
			return c.Token
		}
	}
	panic("no vector " + name)
}

func kitVerify(t string) (*Verified, error) {
	key, _ := ParsePublicKey(kit.PublicKey.Hex)
	return VerifyToken(t, key, kit.Expect.Product, kit.Expect.Instance)
}

// --- the kit's vectors ----------------------------------------------------------------

func TestTokenVectors(t *testing.T) {
	for _, c := range kit.Tokens {
		_, err := kitVerify(c.Token)
		if (err == nil) != c.Valid {
			t.Fatalf("%s: valid=%v, got %v", c.Name, c.Valid, err)
		}
		if err != nil && err != Reason(c.Error) {
			t.Fatalf("%s: want %s, got %v", c.Name, c.Error, err)
		}
	}
	if v, _ := kitVerify(token("in-grace")); !v.InGrace {
		t.Fatal("in-grace")
	}
	v, _ := kitVerify(token("valid"))
	if v.InGrace || strings.Join(v.Claims.Entitlements, ",") != "pro" || v.Claims.Product != kit.Expect.Product {
		t.Fatalf("valid: %+v", v)
	}
	if v, _ := kitVerify(token("lifetime")); !v.Claims.Exp.IsZero() {
		t.Fatal("lifetime has an exp")
	}
}

func TestValidateVectors(t *testing.T) {
	for _, c := range kit.ValidateResponses {
		status := 0
		if c.StatusCode != nil {
			status = *c.StatusCode
		}
		got := DecideValidate(status, c.Body, func(tok string) bool { _, err := kitVerify(tok); return err == nil })
		if string(got) != c.Action {
			t.Fatalf("%s: want %s, got %s", c.Name, c.Action, got)
		}
	}
}

// --- tokens signed here, for the edges ------------------------------------------------

var signer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(header string, claims any) string {
	body, _ := json.Marshal(claims)
	signed := b64([]byte(header)) + "." + b64(body)
	return signed + "." + b64(ed25519.Sign(signer, []byte(signed)))
}

func own(claims any) (*Verified, error) {
	return VerifyToken(sign(`{"alg":"EdDSA","kid":"t","typ":"JWT"}`, claims), signer.Public().(ed25519.PublicKey), "p", "m")
}

func TestOwnTokens(t *testing.T) {
	now := time.Now().Unix()
	base := func(extra map[string]any) map[string]any {
		c := map[string]any{"key": "K", "product": "p", "instance": "m", "plan": "pro",
			"entitlements": []any{"pro", "export", 7}, "iat": now}
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	grace, err := own(base(map[string]any{"expires_at": now - 10, "exp": now + 1000}))
	if err != nil || !grace.InGrace || grace.Claims.ExpiresAt.Unix() != now-10 || grace.Claims.Plan != "pro" ||
		strings.Join(grace.Claims.Entitlements, ",") != "pro,export" || grace.Claims.IssuedAt.Unix() != now {
		t.Fatalf("grace: %+v %v", grace, err)
	}
	lifetime, err := own(base(map[string]any{"expires_at": nil}))
	if err != nil || lifetime.InGrace || !lifetime.Claims.Exp.IsZero() || !lifetime.Claims.ExpiresAt.IsZero() {
		t.Fatalf("lifetime: %+v %v", lifetime, err)
	}
	refused := map[Reason]map[string]any{
		ReasonExpired:  {"exp": now - 1},
		ReasonProduct:  {"product": "other"},
		ReasonInstance: {"instance": "other"},
	}
	for want, extra := range refused {
		if _, err := own(base(extra)); err != want {
			t.Fatalf("want %s, got %v", want, err)
		}
	}
	if _, err := own(base(map[string]any{"exp": float64(now-1) + 0.5})); err != ReasonExpired {
		t.Fatal("a fractional exp in the past")
	}
	missing := base(nil)
	delete(missing, "product")
	if _, err := VerifyToken(sign(`{"alg":"EdDSA"}`, missing), signer.Public().(ed25519.PublicKey), "", "m"); err != ReasonProduct {
		t.Fatal("a missing product claim must not equal an empty product")
	}
	// The signature is checked before the claims are read.
	if _, err := kitVerify(sign(`{"alg":"EdDSA"}`, base(nil))); err != ReasonSignature {
		t.Fatal("another key")
	}
	pub := signer.Public().(ed25519.PublicKey)
	good := sign(`{"alg":"EdDSA"}`, base(nil))
	for tok, want := range map[string]Reason{
		"e30.e30":            ReasonMalformed, // two parts
		"a.b.c.d":            ReasonMalformed,
		"bm90IGpzb24.e30.AA": ReasonMalformed, // the header isn't JSON
		"bnVsbA.e30.AA":      ReasonMalformed, // the header is JSON null
		good + "=":           ReasonSignature, // padding
	} {
		if _, err := VerifyToken(tok, pub, "p", "m"); err != want {
			t.Fatalf("%q: want %s, got %v", tok, want, err)
		}
	}
	head, sig := good[:strings.LastIndex(good, ".")], good[strings.LastIndex(good, ".")+1:]
	if _, err := VerifyToken(head+"."+sig[:10]+"\n"+sig[10:], pub, "p", "m"); err != ReasonSignature {
		t.Fatal("a line break inside the signature")
	}
	if _, err := own([]any{"not", "an", "object"}); err != ReasonMalformed {
		t.Fatal("claims that aren't an object")
	}
	if _, err := VerifyToken(good, pub[:31], "p", "m"); err == nil {
		t.Fatal("a short key must not verify (and must not panic)")
	}
}

func TestAlteredSignatureIsRefused(t *testing.T) {
	tok := sign(`{"alg":"EdDSA"}`, map[string]any{"product": "p", "instance": "m"})
	signed := tok[:strings.LastIndex(tok, ".")]
	pub := signer.Public().(ed25519.PublicKey)
	if _, err := VerifyToken(tok, pub, "p", "m"); err != nil {
		t.Fatal(err)
	}
	// S + L satisfies the same equation: malleable, so it must be refused.
	sig := ed25519.Sign(signer, []byte(signed))
	le := func(b []byte) []byte { // little endian <-> big endian
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return r
	}
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	s := new(big.Int).Add(new(big.Int).SetBytes(le(sig[32:])), l)
	altered := append(append([]byte{}, sig[:32]...), le(s.FillBytes(make([]byte, 32)))...)
	if _, err := VerifyToken(signed+"."+b64(altered), pub, "p", "m"); err != ReasonSignature {
		t.Fatalf("S + L: %v", err)
	}
}

// --- the client against a scripted server ---------------------------------------------

type answer struct {
	status int
	body   any // JSON, a raw string, or nil for a dropped connection
}

type call struct {
	method, path string
	query        url.Values
	body         map[string]any
	keyHeader    string
}

type server struct {
	*httptest.Server
	mu    sync.Mutex
	calls []call
}

func (s *server) log() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call{}, s.calls...)
}

func serve(t *testing.T, routes map[string]answer) *server {
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/t/acme")
		var body map[string]any
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			json.Unmarshal(b, &body)
		}
		s.mu.Lock()
		s.calls = append(s.calls, call{r.Method, path, r.URL.Query(), body, r.Header.Get("X-License-Key")})
		s.mu.Unlock()
		a, ok := routes[path]
		if !ok {
			a = answer{404, map[string]any{"detail": "Not Found"}}
		}
		switch b := a.body.(type) {
		case nil:
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close() // no answer at all
		case string:
			w.WriteHeader(a.status)
			io.WriteString(w, b)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(a.status)
			json.NewEncoder(w).Encode(b)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func client(t *testing.T, routes map[string]answer, stored *Stored) (*Client, *server) {
	inst, _ := NewInstance("machine", kit.Expect.Instance)
	return clientFor(t, inst, routes, stored)
}

func clientFor(t *testing.T, inst Instance, routes map[string]answer, stored *Stored) (*Client, *server) {
	s := serve(t, routes)
	c, err := New(Config{ServerURL: s.URL + "/t/acme/", Product: kit.Expect.Product, PublicKey: kit.PublicKey.Hex,
		Instance: inst, Storage: NewMemoryStorage(stored)})
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func stored(name string, checkedAt, triedAt int64) *Stored {
	return &Stored{Key: "K", Token: token(name), CheckedAt: checkedAt, TriedAt: triedAt}
}

func licenseError(err error) *LicenseError {
	var e *LicenseError
	errors.As(err, &e)
	return e
}

var ctx = context.Background()

func TestActivateAndStatus(t *testing.T) {
	ok := answer{200, map[string]any{"status": "ok", "token": token("valid")}}
	c, s := client(t, map[string]answer{"/v1/activate": ok}, nil)
	claims, err := c.Activate(ctx, " TEST-VALID ", "")
	if err != nil || claims.Product != kit.Expect.Product {
		t.Fatal(claims, err)
	}
	got := s.log()[0]
	if got.method != "POST" || got.path != "/v1/activate" || got.body["license_key"] != "TEST-VALID" {
		t.Fatalf("%+v", got)
	}
	if inst, _ := json.Marshal(got.body["instance"]); string(inst) != `{"id":"`+kit.Expect.Instance+`","type":"machine"}` {
		t.Fatal(string(inst))
	}
	if _, has := got.body["email"]; has {
		t.Fatal("email sent though empty")
	}
	if c.storage.Get().Key != "TEST-VALID" || c.Status().State != StateActive {
		t.Fatal("not stored")
	}
	if !c.HasEntitlement("pro") || c.HasEntitlement("agency") {
		t.Fatal("entitlements")
	}

	c, s = client(t, map[string]answer{"/v1/activate": ok}, nil)
	c.Activate(ctx, "K", "buyer@example.com")
	if s.log()[0].body["email"] != "buyer@example.com" {
		t.Fatal("email")
	}

	full := answer{409, map[string]any{"detail": "Activation limit reached (3 of 3 seats in use)"}}
	c, _ = client(t, map[string]answer{"/v1/activate": full}, nil)
	_, err = c.Activate(ctx, "TEST-SEATS-FULL", "")
	if e := licenseError(err); e == nil || e.Status != 409 || !strings.Contains(e.Detail, "3 of 3") || c.storage.Get() != nil {
		t.Fatal(err)
	}
	tampered := answer{200, map[string]any{"status": "ok", "token": token("tampered-signature")}}
	c, _ = client(t, map[string]answer{"/v1/activate": tampered}, nil)
	if _, err := c.Activate(ctx, "TEST-VALID", ""); licenseError(err).Status != 200 || c.storage.Get() != nil {
		t.Fatal(err)
	}
	c, _ = client(t, map[string]answer{"/v1/activate": {200, nil}}, nil)
	if _, err := c.Activate(ctx, "K", ""); licenseError(err).Status != 0 {
		t.Fatal(err)
	}
	c, _ = client(t, map[string]answer{"/v1/activate": {500, map[string]any{"detail": "boom"}}}, nil)
	if _, err := c.Activate(ctx, "K", ""); !strings.Contains(err.Error(), "having trouble") || licenseError(err).Status != 500 {
		t.Fatal(err)
	}
	c, _ = client(t, map[string]answer{"/v1/activate": {429, "slow down"}}, nil)
	if _, err := c.Activate(ctx, "K", ""); !strings.Contains(err.Error(), "Wait a minute") {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c, _ = client(t, map[string]answer{"/v1/activate": ok}, nil)
	if _, err := c.Activate(cancelled, "K", ""); licenseError(err).Status != 0 || c.storage.Get() != nil {
		t.Fatal("a cancelled context is no answer")
	}

	state := func(name string) Status { c, _ := client(t, nil, stored(name, 0, 0)); return c.Status() }
	if state("in-grace").State != StateGrace || state("expired").State != StateExpired {
		t.Fatal("grace, expired")
	}
	if w := state("wrong-instance"); w.State != StateNone || w.Reason != ReasonInstance || w.Claims != nil {
		t.Fatalf("%+v", w)
	}
	if c, _ := client(t, nil, nil); c.Status().State != StateNone {
		t.Fatal("none")
	}
	if c, _ := client(t, nil, stored("expired", 0, 0)); c.HasEntitlement("pro") {
		t.Fatal("an expired license unlocks nothing")
	}

	site, _ := Domain("shop.example.com")
	c, s = clientFor(t, site.WithLabel("Main store"), nil, nil)
	c.Activate(ctx, "K", "")
	if inst, _ := json.Marshal(s.log()[0].body["instance"]); string(inst) != `{"id":"shop.example.com","label":"Main store","type":"domain"}` {
		t.Fatal(string(inst))
	}
}

func TestRevalidate(t *testing.T) {
	lifetime := answer{200, map[string]any{"status": "ok", "token": token("lifetime")}}
	c, s := client(t, map[string]answer{"/v1/validate": lifetime}, stored("valid", 0, 0))
	if c.Revalidate(ctx) != RecheckReplace {
		t.Fatal("replace")
	}
	if st := c.storage.Get(); st.Token != token("lifetime") || st.CheckedAt == 0 || st.Key != "K" || s.log()[0].body["license_key"] != "K" {
		t.Fatalf("%+v", st)
	}

	for _, a := range []answer{
		{503, map[string]any{"detail": "down"}},
		{200, "<html>hotel wifi</html>"},
		{200, nil},
		{200, map[string]any{"status": "ok", "token": token("wrong-key")}},
		{404, map[string]any{"detail": "Not Found"}},
	} {
		c, _ := client(t, map[string]answer{"/v1/validate": a}, stored("valid", 0, 0))
		if got := c.Revalidate(ctx); got != RecheckKeep {
			t.Fatalf("%+v: %s", a, got)
		}
		if st := c.storage.Get(); st.Token != token("valid") || st.CheckedAt != 0 || st.TriedAt == 0 {
			t.Fatalf("%+v: %+v", a, st)
		}
	}
	for _, a := range []answer{
		{200, map[string]any{"status": "revoked"}},
		{404, map[string]any{"detail": "Instance not activated"}},
	} {
		c, _ := client(t, map[string]answer{"/v1/validate": a}, stored("valid", 0, 0))
		if c.Revalidate(ctx) != RecheckDrop || c.storage.Get() != nil {
			t.Fatalf("%+v", a)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c, _ = client(t, map[string]answer{"/v1/validate": {200, map[string]any{"status": "revoked"}}}, stored("valid", 0, 0))
	if c.Revalidate(cancelled) != RecheckKeep || c.storage.Get() == nil {
		t.Fatal("a cancelled context keeps the license")
	}

	now := time.Now().Unix()
	due := func(checked, tried int64) Recheck {
		c, _ := client(t, map[string]answer{"/v1/validate": {503, map[string]any{}}}, stored("valid", checked, tried))
		return c.RevalidateIfDue(ctx, 5)
	}
	if due(now-3600, 0) != RecheckNotDue || due(now-6*86400, now-60) != RecheckNotDue || due(now-6*86400, now-7*3600) != RecheckKeep {
		t.Fatal("due")
	}
	if c, _ := client(t, nil, nil); c.RevalidateIfDue(ctx, 5) != RecheckNone || c.Revalidate(ctx) != RecheckNone {
		t.Fatal("none")
	}
}

func TestDeactivate(t *testing.T) {
	for _, a := range []answer{{404, map[string]any{"detail": "Instance not activated"}}, {200, map[string]any{"status": "ok"}}} {
		c, _ := client(t, map[string]answer{"/v1/deactivate": a}, stored("valid", 0, 0))
		if err := c.Deactivate(ctx); err != nil || c.storage.Get() != nil {
			t.Fatal(err)
		}
	}
	c, _ := client(t, map[string]answer{"/v1/deactivate": {200, nil}}, stored("valid", 0, 0))
	if c.Deactivate(ctx) == nil || c.storage.Get() == nil {
		t.Fatal("a network error keeps the license")
	}
	c, s := client(t, nil, nil)
	if c.Deactivate(ctx) != nil || len(s.log()) != 0 {
		t.Fatal("nothing to deactivate")
	}
}

func TestUpdates(t *testing.T) {
	release := func(extra map[string]any) answer {
		a := map[string]any{"latest": "1.10.0", "changelog": nil, "download_url": "/v1/download/3?lic=1&exp=9&sig=x"}
		for k, v := range extra {
			a[k] = v
		}
		return answer{200, a}
	}
	c, s := client(t, map[string]answer{"/v1/update": release(nil)}, stored("valid", 0, 0))
	u, err := c.CheckForUpdate(ctx, "1.9.2", "", "")
	if err != nil || u.DownloadURL != s.URL+"/t/acme/v1/download/3?lic=1&exp=9&sig=x" || u.Raw["download_url"] != u.DownloadURL ||
		u.Latest != "1.10.0" || u.Changelog != "" || u.Signature != "" {
		t.Fatalf("%+v %v", u, err)
	}
	q := s.log()[0].query
	if q.Has("license_key") || q.Get("version") != "1.9.2" || q.Get("channel") != "stable" || q.Has("target") {
		t.Fatal(q)
	}
	if s.log()[0].keyHeader != "K" {
		t.Fatal("the key must travel in X-License-Key")
	}
	if u, _ := c.CheckForUpdate(ctx, "1.10.0", "stable", ""); u != nil {
		t.Fatal("up to date")
	}
	if u, _ := c.CheckForUpdate(ctx, "1.11.0-beta", "stable", ""); u != nil {
		t.Fatal("a newer pre-release is running")
	}
	c, _ = client(t, map[string]answer{"/v1/update": {404, map[string]any{"detail": "No releases"}}}, stored("valid", 0, 0))
	if u, err := c.CheckForUpdate(ctx, "1.0.0", "", ""); u != nil || err != nil {
		t.Fatal("no releases")
	}
	c, _ = client(t, map[string]answer{"/v1/update": {403, map[string]any{"detail": "License expired"}}}, stored("valid", 0, 0))
	if _, err := c.CheckForUpdate(ctx, "1.0.0", "", ""); err == nil || err.Error() != "License expired" {
		t.Fatal(err)
	}
	c, s = client(t, map[string]answer{"/v1/update": release(map[string]any{"signature": "sig-win"})}, stored("valid", 0, 0))
	if u, _ := c.CheckForUpdate(ctx, "1.0.0", "", "windows-x86_64"); u.Signature != "sig-win" || s.log()[0].query.Get("target") != "windows-x86_64" {
		t.Fatal("platform build")
	}
	c, _ = client(t, map[string]answer{"/v1/update": release(map[string]any{"download_url": "HTTPS://cdn.example.com/f.zip"})}, stored("valid", 0, 0))
	if u, _ := c.CheckForUpdate(ctx, "1.0.0", "", ""); u.DownloadURL != "HTTPS://cdn.example.com/f.zip" {
		t.Fatal("an absolute link stays")
	}
	c, s = client(t, nil, &Stored{Key: "A B&C=D", Token: "x"})
	c.CheckForUpdate(ctx, "1.0.0", "", "")
	if s.log()[0].query.Has("license_key") || s.log()[0].keyHeader != "A B&C=D" {
		t.Fatal("the key must stay out of the query")
	}
	if c, _ := client(t, nil, nil); c != nil {
		if u, err := c.CheckForUpdate(ctx, "1.0.0", "", ""); u != nil || err != nil {
			t.Fatal("no license")
		}
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.10.0", "1.9.2", 1}, {"1.2", "1.2.0", 0}, {"v2.0.0", "2.0.0+build.7", 0},
		{"2.0.0-beta", "2.0.0", -1}, {"2.0.0-alpha", "2.0.0-beta", -1}, {"2.0.0-rc.2", "2.0.0-rc.10", -1},
		{"2.0.0", "1.99", 1}, {" 1.0.1 ", "1.0.0", 1}, {"1.0.0-1", "1.0.0-a", -1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Fatalf("%s vs %s: want %d, got %d", c.a, c.b, c.want, got)
		}
	}
}

// --- setup ----------------------------------------------------------------------------

func TestSetup(t *testing.T) {
	inst, _ := NewInstance("machine", "m")
	setup := func(u, key string) error {
		_, err := New(Config{ServerURL: u, Product: "p", PublicKey: key, Instance: inst, Storage: NewMemoryStorage(nil)})
		return err
	}
	k := kit.PublicKey.Hex
	for _, u := range []string{"http://api.example.com/t/acme", "http://localhost.example.com", "http://localhost@example.com",
		"https://", "ftp://api.example.com", "api.example.com"} {
		if setup(u, k) == nil {
			t.Fatalf("%s must be refused", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:5180/t/demo/sandbox", "http://localhost:5180", "http://[::1]:5180", "HTTPS://api.example.com/t/acme"} {
		if err := setup(u, k); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
	}
	if setup("https://api.example.com", "abc123") == nil || setup("https://api.example.com", strings.Repeat("g", 64)) == nil {
		t.Fatal("a malformed key fails at setup")
	}
	if _, err := New(Config{ServerURL: "https://a.example.com", Product: "p", PublicKey: k, Storage: NewMemoryStorage(nil)}); err == nil {
		t.Fatal("an instance is required")
	}
	if _, err := New(Config{ServerURL: "https://a.example.com", PublicKey: k, Instance: inst, Storage: NewMemoryStorage(nil)}); err == nil {
		t.Fatal("a product is required")
	}
	if _, err := New(Config{ServerURL: "https://a.example.com", Product: "p", PublicKey: k, Instance: inst}); err == nil {
		t.Fatal("storage is required")
	}
	if d, _ := Domain("  HTTPS://www.Shop.Example.com:8443/store?x=1 "); d.ID() != "shop.example.com" || d.Kind() != "domain" {
		t.Fatal(d)
	}
	if m, _ := NewInstance("machine", "  abc  "); m.ID() != "abc" {
		t.Fatal(m)
	}
	_, e1 := NewInstance("server", "x")
	_, e2 := NewInstance("machine", "  ")
	_, e3 := Domain("https://")
	if e1 == nil || e2 == nil || e3 == nil {
		t.Fatal("bad instances")
	}

	via := []*http.Request{{URL: &url.URL{Scheme: "https"}}}
	if defaultClient.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "http"}}, via) == nil ||
		defaultClient.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "https"}}, via) != nil {
		t.Fatal("the default client follows https redirects but never down to http")
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	m1, err := Machine(filepath.Join(dir, "install-id"))
	if _, herr := hex.DecodeString(m1.ID()); err != nil || len(m1.ID()) != 64 || herr != nil || strings.ToLower(m1.ID()) != m1.ID() {
		t.Fatal(m1, err)
	}
	if m2, _ := Machine(filepath.Join(dir, "install-id")); m2 != m1 {
		t.Fatal("the same on the next run")
	}
	path := filepath.Join(dir, "data", "license.json")
	fs := FileStorage{path}
	if fs.Get() != nil {
		t.Fatal("empty")
	}
	s := Stored{Key: "K", Token: "T", CheckedAt: 1, TriedAt: 2}
	if err := fs.Set(s); err != nil || *fs.Get() != s {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 || entries[0].Name() != "license.json" {
		t.Fatal("temp files left behind")
	}
	s.Key = "K2"
	if fs.Set(s); fs.Get().Key != "K2" {
		t.Fatal("replace")
	}
	if info, _ := os.Stat(path); os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode())
	}
	// The Python and Rust SDKs' file reads the same.
	os.WriteFile(path, []byte(`{"checked_at":1,"key":"K","token":"T","tried_at":2}`), 0o600)
	if fs.Get().TriedAt != 2 {
		t.Fatal("other SDKs' file")
	}
	for _, damaged := range []string{"{not json", "null", `{"key":"K"}`, `{"key":1,"token":"T"}`} {
		os.WriteFile(path, []byte(damaged), 0o600)
		if fs.Get() != nil {
			t.Fatalf("%s must read as no license", damaged)
		}
	}
	if fs.Clear() != nil || fs.Clear() != nil || fs.Get() != nil {
		t.Fatal("clear twice")
	}
}
