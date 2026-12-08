// Copyright (c) 2026 Signet. MIT License: https://opensource.org/license/mit

// Package signet checks licenses against a Signet server: activate a key, check it
// offline whenever you like, re-check it in the background, free the seat, and find
// updates. It implements the client spec (<server>/kit/spec.md) exactly, and its tests
// run every case in the kit's test vectors. Standard library only.
//
// A Client is safe for concurrent use.
package signet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version is this SDK's version, sent in the User-Agent.
const Version = "1.0.0"

const (
	day   = 86400.0
	retry = 6 * 3600.0 // a failed re-check is retried this much later
)

// The only two 404 answers that mean "not licensed here" (spec, Re-checking).
var dropping = map[string]bool{"Instance not activated": true, "Unknown license key for this product": true}

// LicenseError is a refusal from the license server. Detail is a sentence written for
// the user: show it as is. Status is the HTTP status, or 0 when the server couldn't be
// reached (or the license file couldn't be written).
type LicenseError struct {
	Status int
	Detail string
}

func (e *LicenseError) Error() string { return e.Detail }

// --- tokens ------------------------------------------------------------------------

// Reason names the step that rejected a token, as the spec names them. It is the error
// VerifyToken returns, so it can be compared directly: err == signet.ReasonExpired.
type Reason string

const (
	ReasonMalformed Reason = "malformed"
	ReasonAlgorithm Reason = "algorithm"
	ReasonSignature Reason = "signature"
	ReasonExpired   Reason = "expired"
	ReasonProduct   Reason = "product"
	ReasonInstance  Reason = "instance"
)

func (r Reason) Error() string { return "signet: license token refused (" + string(r) + ")" }

// ParsePublicKey reads the license public key: raw Ed25519, written as the console's 64
// hex characters.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("signet: the public key is 64 hex characters (raw Ed25519)")
	}
	return ed25519.PublicKey(b), nil
}

// Claims is what a verified token says. A zero time means the claim is absent.
type Claims struct {
	Key      string
	Product  string
	Instance string
	Plan     string // the plan's name, for display
	// Entitlements are the features this license unlocks: gate features on these.
	Entitlements []string
	ExpiresAt    time.Time // when the license expires, for display; zero = lifetime
	Exp          time.Time // when it stops working: ExpiresAt plus the grace period; zero = never
	IssuedAt     time.Time
	Raw          map[string]any // every claim as signed, including any not listed above
}

// Verified is a token that passed every check. InGrace: past ExpiresAt but before Exp,
// so the license still works; show a renewal notice.
type Verified struct {
	Claims  Claims
	InGrace bool
}

// VerifyToken checks a license token in the order the spec gives. The error is a Reason.
func VerifyToken(token string, publicKey ed25519.PublicKey, product, instance string) (*Verified, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("signet: the public key is 32 bytes (raw Ed25519)")
	}

	// 1. Three parts, or reject.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ReasonMalformed
	}

	// 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
	header, ok := jsonPart(parts[0])
	if !ok {
		return nil, ReasonMalformed
	}
	if alg, _ := header["alg"].(string); alg != "EdDSA" {
		return nil, ReasonAlgorithm
	}

	// 3. The signature over the bytes as received, never re-encoded JSON. Go refuses a
	//    non-canonical S, so a signature can't be altered and still pass.
	sig, ok := b64url(parts[2])
	if !ok || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ReasonSignature
	}
	claims, ok := jsonPart(parts[1])
	if !ok {
		return nil, ReasonMalformed
	}

	// 4. exp absent = lifetime; exp passed = the license is over.
	now := float64(time.Now().UnixNano()) / 1e9
	if exp, ok := claims["exp"].(float64); ok && now >= exp {
		return nil, ReasonExpired
	}

	// 5. Signed for this product and this site or machine.
	if p, ok := claims["product"].(string); !ok || p != product {
		return nil, ReasonProduct
	}
	if i, ok := claims["instance"].(string); !ok || i != instance {
		return nil, ReasonInstance
	}

	expiresAt, ok := claims["expires_at"].(float64)
	return &Verified{Claims: claimsFrom(claims), InGrace: ok && now > expiresAt}, nil
}

// b64url decodes base64url without padding, as JWS uses it. Go's decoder skips line
// breaks, so the alphabet is checked first.
func b64url(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

func jsonPart(part string) (map[string]any, bool) {
	raw, ok := b64url(part)
	if !ok {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func claimsFrom(m map[string]any) Claims {
	text := func(k string) string { s, _ := m[k].(string); return s }
	at := func(k string) time.Time {
		if f, ok := m[k].(float64); ok {
			return time.Unix(int64(f), 0)
		}
		return time.Time{}
	}
	var entitlements []string
	if list, ok := m["entitlements"].([]any); ok {
		for _, e := range list {
			if s, ok := e.(string); ok {
				entitlements = append(entitlements, s)
			}
		}
	}
	return Claims{
		Key: text("key"), Product: text("product"), Instance: text("instance"), Plan: text("plan"),
		Entitlements: entitlements, ExpiresAt: at("expires_at"), Exp: at("exp"), IssuedAt: at("iat"),
		Raw: m,
	}
}

// --- what is licensed ---------------------------------------------------------------

// Instance is what is being licensed: a site ("domain") or an installed copy ("machine").
type Instance struct {
	kind, id, label string
}

// host is the server's own normalization, so the token's instance always equals ours.
func host(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	for _, prefix := range []string{"https://", "http://", "www."} {
		d = strings.TrimPrefix(d, prefix)
	}
	d, _, _ = strings.Cut(d, "/")
	d, _, _ = strings.Cut(d, ":")
	return d
}

// NewInstance makes an instance of kind "domain" or "machine". A domain is reduced to
// its bare host.
func NewInstance(kind, id string) (Instance, error) {
	switch kind {
	case "domain":
		id = host(id)
	case "machine":
		id = strings.TrimSpace(id)
	default:
		return Instance{}, errors.New(`signet: the instance type is "domain" or "machine"`)
	}
	if id == "" {
		return Instance{}, errors.New("signet: the instance ID is empty")
	}
	return Instance{kind: kind, id: id}, nil
}

// Domain is a site, from its URL or host: https://www.Shop.example.com/x becomes
// shop.example.com. Pass the URL your app is configured with, never a request's Host
// header (the visitor controls it).
func Domain(urlOrHost string) (Instance, error) { return NewInstance("domain", urlOrHost) }

// Machine is an installed copy: a random ID created on first run and kept in idFile,
// sent as its SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a
// new machine, so deactivate on uninstall or sign-out.
func Machine(idFile string) (Instance, error) {
	b, _ := os.ReadFile(idFile)
	seed := strings.TrimSpace(string(b))
	if seed == "" {
		r := make([]byte, 16)
		if _, err := rand.Read(r); err != nil {
			return Instance{}, err
		}
		seed = hex.EncodeToString(r)
		if err := writePrivate(idFile, []byte(seed)); err != nil {
			return Instance{}, err
		}
	}
	sum := sha256.Sum256([]byte(seed))
	return Instance{kind: "machine", id: hex.EncodeToString(sum[:])}, nil
}

// WithLabel adds free text shown to the seller, such as "Office laptop".
func (i Instance) WithLabel(label string) Instance { i.label = label; return i }

func (i Instance) Kind() string  { return i.kind }
func (i Instance) ID() string    { return i.id }
func (i Instance) Label() string { return i.label }

func (i Instance) toJSON() map[string]string {
	m := map[string]string{"type": i.kind, "id": i.id}
	if i.label != "" {
		m["label"] = i.label
	}
	return m
}

// --- where the license is kept ------------------------------------------------------

// writePrivate writes to a temp file beside the target (mode 600), then replaces the
// target in one step, so a reader never sees half a write.
func writePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".signet-*.tmp") // created with mode 600
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Stored is what is kept between runs: the key, its latest verified token, and when it
// was last re-checked and last tried, in Unix seconds. Its JSON is the same as the
// Python and Rust SDKs' license file.
type Stored struct {
	Key       string `json:"key"`
	Token     string `json:"token"`
	CheckedAt int64  `json:"checked_at"`
	TriedAt   int64  `json:"tried_at"`
}

// ParseStored reads a stored license; nil for anything that isn't one, so a damaged
// file reads as no license.
func ParseStored(data []byte) *Stored {
	var v struct {
		Key       *string `json:"key"`
		Token     *string `json:"token"`
		CheckedAt float64 `json:"checked_at"`
		TriedAt   float64 `json:"tried_at"`
	}
	if json.Unmarshal(data, &v) != nil || v.Key == nil || v.Token == nil {
		return nil
	}
	return &Stored{Key: *v.Key, Token: *v.Token, CheckedAt: int64(v.CheckedAt), TriedAt: int64(v.TriedAt)}
}

// Storage is where the license is kept. Any type with these three methods works (a
// database row, the system keychain); json.Marshal and ParseStored give the text to keep.
// It must be safe for concurrent use.
type Storage interface {
	Get() *Stored // nil when there is none
	Set(Stored) error
	Clear() error
}

// FileStorage keeps the license as JSON in one file (mode 600). It holds the license
// key: keep it with the app's private data.
type FileStorage struct{ Path string }

func (f FileStorage) Get() *Stored {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return nil
	}
	return ParseStored(b)
}

func (f FileStorage) Set(s Stored) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writePrivate(f.Path, b)
}

func (f FileStorage) Clear() error {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// MemoryStorage keeps the license in memory only: for tests and one-off tools.
type MemoryStorage struct {
	mu    sync.Mutex
	value *Stored
}

// NewMemoryStorage starts with value, which may be nil.
func NewMemoryStorage(value *Stored) *MemoryStorage { return &MemoryStorage{value: value} }

func (m *MemoryStorage) Get() *Stored {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.value == nil {
		return nil
	}
	v := *m.value
	return &v
}

func (m *MemoryStorage) Set(s Stored) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.value = &s
	return nil
}

func (m *MemoryStorage) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.value = nil
	return nil
}

// --- the client ---------------------------------------------------------------------

// State is the license as checked offline. StateGrace still works: show a renewal notice.
type State string

const (
	StateActive  State = "active"
	StateGrace   State = "grace"
	StateExpired State = "expired"
	StateNone    State = "none"
)

// Status is the stored license, checked offline.
type Status struct {
	State  State
	Claims *Claims // set when the state is active or grace
	Reason Reason  // why a stored token was refused
}

// Recheck is what a re-check did.
type Recheck string

const (
	// RecheckReplace: a verified token replaced the stored one (renewals and plan
	// changes arrive this way).
	RecheckReplace Recheck = "replace"
	// RecheckKeep: the stored license was kept, as no answer could be trusted (offline,
	// an outage, a proxy or captive portal, a token that didn't verify).
	RecheckKeep Recheck = "keep"
	// RecheckDrop: a definitive answer (revoked, refunded, deactivated elsewhere); the
	// license was removed.
	RecheckDrop Recheck = "drop"
	// RecheckNone: no license is stored.
	RecheckNone Recheck = "none"
	// RecheckNotDue: from RevalidateIfDue, not time yet.
	RecheckNotDue Recheck = "not-due"
)

// DecideValidate is the spec's re-check table as a pure function, so the kit's test
// vectors can drive it. status 0 is a network error; body is the parsed JSON (a string
// when the body wasn't JSON). Only definitive verdicts remove a license: an answer that
// can't be verified is no answer.
func DecideValidate(status int, body any, verifies func(token string) bool) Recheck {
	m, isObject := body.(map[string]any)
	switch {
	case status == 200 && isObject:
		switch s, _ := m["status"].(string); s {
		case "revoked", "refunded":
			return RecheckDrop
		case "ok":
			if token, ok := m["token"].(string); ok && verifies(token) {
				return RecheckReplace
			}
		}
	case status == 404 && isObject:
		if d, _ := m["detail"].(string); dropping[d] {
			return RecheckDrop
		}
	}
	return RecheckKeep
}

// Update is the newest release, offered when it is newer than the running version.
type Update struct {
	Latest      string
	DownloadURL string // absolute, and valid for 15 minutes: download right away
	Changelog   string
	// Signature is a platform build's own update signature (Tauri's .sig, Sparkle's
	// edSignature): yours to verify before installing.
	Signature string
	Raw       map[string]any // the whole answer, including metadata such as "mandatory"
}

// Config sets up a Client.
type Config struct {
	// ServerURL is your account's server URL from the console, for example
	// https://api.example.com/t/acme (append /sandbox while developing).
	ServerURL string
	Product   string // the product's ID
	// PublicKey is the live public key, 64 hex characters, written into your code. Never
	// fetch it at runtime, and never read it from a file or setting the user can edit.
	PublicKey string
	Instance  Instance
	Storage   Storage
	// HTTPClient is optional: your own for a proxy or your own certificates. The default
	// times out after 10 seconds and won't follow a redirect from https to http.
	HTTPClient *http.Client
}

// Client activates, checks, re-checks, deactivates and finds updates for one product on
// one site or machine.
type Client struct {
	base, product string
	publicKey     ed25519.PublicKey
	instance      Instance
	storage       Storage
	http          *http.Client
}

var defaultClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("refused a redirect from https to http")
		}
		return nil
	},
}

// checkURL allows plain http only for localhost, as the spec's security checklist says.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil {
		h := strings.ToLower(u.Hostname())
		local := h == "localhost" || h == "127.0.0.1" || h == "::1"
		if h != "" && (u.Scheme == "https" || u.Scheme == "http" && local) {
			return nil
		}
	}
	return errors.New("signet: the server URL must use https (http is allowed for localhost only)")
}

// New makes a Client. Its errors are setup mistakes: fix the code.
func New(c Config) (*Client, error) {
	if err := checkURL(c.ServerURL); err != nil {
		return nil, err
	}
	key, err := ParsePublicKey(c.PublicKey)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Product == "":
		return nil, errors.New("signet: Product is empty")
	case c.Instance.kind == "":
		return nil, errors.New("signet: set Instance with Domain, Machine or NewInstance")
	case c.Storage == nil:
		return nil, errors.New("signet: Storage is nil")
	}
	h := c.HTTPClient
	if h == nil {
		h = defaultClient
	}
	return &Client{
		// Appended to as given: resolving against the host would lose /t/<account>.
		base:    strings.TrimRight(c.ServerURL, "/"),
		product: c.Product, publicKey: key, instance: c.Instance, storage: c.Storage, http: h,
	}, nil
}

// Instance is what this client licenses.
func (c *Client) Instance() Instance { return c.instance }

// Verify checks a token against this client's key, product and instance.
func (c *Client) Verify(token string) (*Verified, error) {
	return VerifyToken(token, c.publicKey, c.product, c.instance.id)
}

// Activate activates this site or machine and stores the license. On refusal the error
// is a *LicenseError with a sentence to show the user, and nothing is stored. email is
// optional.
func (c *Client) Activate(ctx context.Context, key, email string) (*Claims, error) {
	key = strings.TrimSpace(key)
	status, body := c.call(ctx, "POST", "/v1/activate", c.body(key, email), nil)
	if status != 200 {
		return nil, refusal(status, body)
	}
	token := field(body, "token")
	v, err := c.Verify(token)
	if err != nil {
		return nil, &LicenseError{200, "The server's answer couldn't be verified. Nothing was stored."}
	}
	t := time.Now().Unix()
	if err := c.storage.Set(Stored{Key: key, Token: token, CheckedAt: t, TriedAt: t}); err != nil {
		return nil, unsaved(err)
	}
	return &v.Claims, nil
}

// Status is the stored license, checked offline. Call it as often as you like: no network.
func (c *Client) Status() Status {
	s := c.storage.Get()
	if s == nil {
		return Status{State: StateNone}
	}
	v, err := c.Verify(s.Token)
	if err != nil {
		r, _ := err.(Reason)
		if r == ReasonExpired {
			return Status{State: StateExpired, Reason: r}
		}
		return Status{State: StateNone, Reason: r}
	}
	if v.InGrace {
		return Status{State: StateGrace, Claims: &v.Claims}
	}
	return Status{State: StateActive, Claims: &v.Claims}
}

// HasEntitlement gates features on entitlements from a verified token, never on a flag
// the user can edit.
func (c *Client) HasEntitlement(name string) bool {
	s := c.Status()
	if s.Claims == nil {
		return false
	}
	for _, e := range s.Claims.Entitlements {
		if e == name {
			return true
		}
	}
	return false
}

// Revalidate is the background re-check: it replaces the token, keeps it, or drops the
// license exactly as the spec's table says. Server trouble never removes a license.
func (c *Client) Revalidate(ctx context.Context) Recheck {
	s := c.storage.Get()
	if s == nil {
		return RecheckNone
	}
	t := time.Now().Unix()
	// ponytail: storage errors here are ignored; the stored license stays as it was and
	// the next re-check tries again. Claim the attempt first, so callers arriving during a
	// slow check don't all repeat it.
	attempt := *s
	attempt.TriedAt = t
	_ = c.storage.Set(attempt)
	status, body := c.call(ctx, "POST", "/v1/validate", c.body(s.Key, ""), nil)
	action := DecideValidate(status, body, func(token string) bool { _, err := c.Verify(token); return err == nil })
	switch action {
	case RecheckReplace:
		_ = c.storage.Set(Stored{Key: s.Key, Token: field(body, "token"), CheckedAt: t, TriedAt: t})
	case RecheckDrop:
		_ = c.storage.Clear()
	}
	return action
}

// RevalidateIfDue is for startup or a timer: it re-checks once everyDays have passed
// since the last success (the spec asks for 3 to 7), and retries a failed attempt after
// 6 hours. Cheap when nothing is due.
func (c *Client) RevalidateIfDue(ctx context.Context, everyDays int) Recheck {
	s := c.storage.Get()
	if s == nil {
		return RecheckNone
	}
	now := float64(time.Now().Unix())
	if now-float64(s.CheckedAt) < float64(everyDays)*day || now-float64(s.TriedAt) < retry {
		return RecheckNotDue
	}
	return c.Revalidate(ctx)
}

// Deactivate frees this seat. The local license is removed when the server confirms (or
// says it wasn't active); on a network failure the error is returned and the license
// kept, so the user can retry.
func (c *Client) Deactivate(ctx context.Context) error {
	s := c.storage.Get()
	if s == nil {
		return nil
	}
	status, body := c.call(ctx, "POST", "/v1/deactivate", c.body(s.Key, ""), nil)
	if status != 200 && status != 404 {
		return refusal(status, body)
	}
	if err := c.storage.Clear(); err != nil {
		return unsaved(err)
	}
	return nil
}

// CheckForUpdate returns the newest release when it is newer than currentVersion, else
// nil. channel "" means "stable". Pass target (for example "windows-x86_64") for that
// platform's build and its Signature, or "" for the release itself. The error is a
// *LicenseError when the license can't get updates (expired, revoked, refunded).
func (c *Client) CheckForUpdate(ctx context.Context, currentVersion, channel, target string) (*Update, error) {
	s := c.storage.Get()
	if s == nil {
		return nil, nil
	}
	if channel == "" {
		channel = "stable"
	}
	q := url.Values{"product": {c.product}, "version": {currentVersion}, "channel": {channel}}
	if target != "" {
		q.Set("target", target)
	}
	status, body := c.call(ctx, "GET", "/v1/update?"+q.Encode(), nil, map[string]string{"X-License-Key": s.Key})
	if status == 404 {
		return nil, nil // nothing published yet, or no build for this platform
	}
	if status != 200 {
		return nil, refusal(status, body)
	}
	m, _ := body.(map[string]any)
	latest, ok1 := m["latest"].(string)
	link, ok2 := m["download_url"].(string)
	if !ok1 || !ok2 || CompareVersions(latest, currentVersion) <= 0 {
		return nil, nil
	}
	// Relative to the account URL: appended like every path here, never resolved against
	// the host.
	if lower := strings.ToLower(link); !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		link = c.base + link
	}
	m["download_url"] = link
	return &Update{Latest: latest, DownloadURL: link, Changelog: field(m, "changelog"),
		Signature: field(m, "signature"), Raw: m}, nil
}

func (c *Client) body(key, email string) map[string]any {
	b := map[string]any{"license_key": key, "product": c.product, "instance": c.instance.toJSON()}
	if email != "" {
		b["email"] = email
	}
	return b
}

// call returns the status (0 when there was no answer) and the body: parsed JSON, or the
// text when it wasn't JSON. headers are extra request headers, or nil.
func (c *Client) call(ctx context.Context, method, path string, body any, headers map[string]string) (int, any) {
	var data io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil
		}
		data = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, data)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "signet-license-go/"+Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil
	}
	var v any
	if json.Unmarshal(text, &v) != nil {
		v = string(text)
	}
	return resp.StatusCode, v
}

func field(body any, k string) string {
	m, _ := body.(map[string]any)
	s, _ := m[k].(string)
	return s
}

func refusal(status int, body any) error {
	detail := field(body, "detail")
	or := func(fallback string) string {
		if detail == "" {
			return fallback
		}
		return detail
	}
	switch {
	case status == 0:
		return &LicenseError{0, "Couldn't reach the license server. Try again later."}
	case status == 429:
		return &LicenseError{429, or("Too many attempts. Wait a minute and try again.")}
	case status >= 500:
		return &LicenseError{status, "The license server is having trouble. Try again later."}
	}
	return &LicenseError{status, or(fmt.Sprintf("The license server refused (%d).", status))}
}

func unsaved(err error) error {
	return &LicenseError{0, fmt.Sprintf("The license file couldn't be written (%v).", err)}
}

// --- versions -----------------------------------------------------------------------

// CompareVersions returns -1, 0 or 1. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and
// a pre-release below its release (2.0.0-beta < 2.0.0). A leading v and build metadata
// (+...) are ignored.
func CompareVersions(a, b string) int {
	na, ra, pa := versionKey(a)
	nb, rb, pb := versionKey(b)
	if c := compareSlices(na, nb, func(x, y uint64) int { return cmp(x < y, x > y) }); c != 0 {
		return c
	}
	if ra != rb {
		return cmp(!ra, ra)
	}
	return compareSlices(pa, pb, func(x, y prePart) int {
		if x.text != y.text { // numbers sort before text, as in semver
			return cmp(!x.text, x.text)
		}
		if x.text {
			return strings.Compare(x.s, y.s)
		}
		return cmp(x.n < y.n, x.n > y.n)
	})
}

type prePart struct {
	text bool
	s    string
	n    uint64
}

func cmp(less, greater bool) int {
	switch {
	case less:
		return -1
	case greater:
		return 1
	}
	return 0
}

func compareSlices[T any](a, b []T, f func(x, y T) int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := f(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp(len(a) < len(b), len(a) > len(b))
}

func number(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return math.MaxUint64
	}
	return n
}

func versionKey(v string) (numbers []uint64, release bool, pre []prePart) {
	v = strings.TrimLeft(strings.TrimSpace(v), "vV")
	v, _, _ = strings.Cut(v, "+")
	main, rest, _ := strings.Cut(v, "-")
	digits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	for _, x := range strings.Split(main, ".") {
		n := uint64(0)
		if digits(x) {
			n = number(x)
		}
		numbers = append(numbers, n)
	}
	for len(numbers) > 0 && numbers[len(numbers)-1] == 0 {
		numbers = numbers[:len(numbers)-1]
	}
	release = rest == ""
	for rest != "" {
		isDigit := rest[0] >= '0' && rest[0] <= '9'
		end := 1
		for end < len(rest) && (rest[end] >= '0' && rest[end] <= '9') == isDigit {
			end++
		}
		run := rest[:end]
		if isDigit {
			pre = append(pre, prePart{n: number(run)})
		} else {
			pre = append(pre, prePart{text: true, s: run})
		}
		rest = rest[end:]
	}
	return numbers, release, pre
}
