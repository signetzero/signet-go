// The SDK against a running server (scripts/sdk_e2e_server.py), through its default HTTP
// client: the sandbox test keys, then a live license through update, download and
// revocation. Skipped unless SIGNET_E2E names that server's data folder.
package signet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const e2eBase = "http://127.0.0.1:5191/t/demo"

func e2eGet(t *testing.T, url, method, bearer string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func e2eRefused(err error, status int, words string) bool {
	var e *LicenseError
	return errors.As(err, &e) && e.Status == status && strings.Contains(e.Detail, words)
}

func TestAgainstARunningServer(t *testing.T) {
	dir := os.Getenv("SIGNET_E2E")
	if dir == "" {
		t.Skip("set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py")
	}
	ctx := context.Background()
	var ids struct {
		ConsoleToken string `json:"console_token"`
		LicenseID    int    `json:"license_id"`
	}
	b, _ := os.ReadFile(filepath.Join(dir, "ids.json"))
	if err := json.Unmarshal(b, &ids); err != nil {
		t.Fatal(err)
	}
	var keys map[string]struct{ Hex string }
	_, kb := e2eGet(t, e2eBase+"/kit/keys.json", "GET", "")
	json.Unmarshal(kb, &keys)
	sandboxKey, liveKey := keys["sandbox"].Hex, keys["live"].Hex
	machine, err := Machine(filepath.Join(dir, "go-client", "install-id"))
	if err != nil {
		t.Fatal(err)
	}
	machine = machine.WithLabel("Test laptop")
	client := func(url, key string, inst Instance, st Storage) *Client {
		c, err := New(Config{ServerURL: url, Product: "cli-tool", PublicKey: key, Instance: inst, Storage: st})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	check := func(name string, ok bool) {
		t.Helper()
		if !ok {
			t.Fatal(name)
		}
	}
	sandbox := e2eBase + "/sandbox"

	// sandbox
	sbStore := NewMemoryStorage(nil)
	sb := client(sandbox, sandboxKey, machine, sbStore)
	claims, err := sb.Activate(ctx, "TEST-VALID", "")
	if err != nil {
		t.Fatal(err)
	}
	ents := append([]string{}, claims.Entitlements...)
	sort.Strings(ents)
	check("TEST-VALID activates", claims.Plan == "pro" && strings.Join(ents, ",") == "export,pro" && claims.Instance == machine.ID())
	check("status active offline", sb.Status().State == StateActive && sb.HasEntitlement("export"))
	check("revalidate replaces", sb.Revalidate(ctx) == RecheckReplace)
	sandboxToken := sbStore.Get().Token
	check("deactivate clears", sb.Deactivate(ctx) == nil && sb.Status().State == StateNone)
	l, err := sb.Activate(ctx, "TEST-LIFETIME", "")
	check("TEST-LIFETIME has no exp", err == nil && l.Exp.IsZero())
	_, err = sb.Activate(ctx, "TEST-SEATS-FULL", "")
	check("TEST-SEATS-FULL", e2eRefused(err, 409, "3 of 3"))
	_, err = sb.Activate(ctx, "TEST-EXPIRED", "")
	check("TEST-EXPIRED", e2eRefused(err, 403, "expired"))
	_, err = sb.Activate(ctx, "TEST-SERVER-DOWN", "")
	check("TEST-SERVER-DOWN", e2eRefused(err, 503, "having trouble"))
	_, err = sb.Activate(ctx, "NOPE", "")
	check("an unknown key", e2eRefused(err, 404, "Unknown license key"))
	revoked := client(sandbox, sandboxKey, machine, NewMemoryStorage(&Stored{Key: "TEST-REVOKED", Token: "x"}))
	check("a revoked key is dropped", revoked.Revalidate(ctx) == RecheckDrop && revoked.Status().State == StateNone)
	downStore := NewMemoryStorage(&Stored{Key: "TEST-SERVER-DOWN", Token: "x"})
	check("an outage keeps the license", client(sandbox, sandboxKey, machine, downStore).Revalidate(ctx) == RecheckKeep &&
		downStore.Get().Key == "TEST-SERVER-DOWN")
	check("the sandbox key is not the live key", sandboxKey != liveKey)

	// live
	file := FileStorage{Path: filepath.Join(dir, "go-client", "license.json")}
	live := client(e2eBase, liveKey, machine, file)
	claims, err = live.Activate(ctx, "DEMO-SDK-0001", "")
	check("activates with the live key", err == nil && claims.Plan == "pro" && live.Status().State == StateActive)
	swapped := client(e2eBase, liveKey, machine, NewMemoryStorage(&Stored{Key: "K", Token: sandboxToken}))
	check("a sandbox token never unlocks live", swapped.Status().Reason == ReasonSignature)
	var onDisk map[string]any
	raw, _ := os.ReadFile(file.Path)
	json.Unmarshal(raw, &onDisk)
	check("the license file holds the key", onDisk["key"] == "DEMO-SDK-0001")
	check("revalidate replaces", live.Revalidate(ctx) == RecheckReplace)
	check("RevalidateIfDue waits", live.RevalidateIfDue(ctx, 5) == RecheckNotDue)

	u, err := live.CheckForUpdate(ctx, "1.0.0", "", "")
	check("an update is offered", err == nil && u.Latest == "1.2.0" && strings.HasPrefix(u.DownloadURL, e2eBase+"/v1/download/"))
	_, zip := e2eGet(t, u.DownloadURL, "GET", "")
	check("the download works", string(zip) == "zip bytes 1.2.0")
	w, err := live.CheckForUpdate(ctx, "1.0.0", "", "windows-x86_64")
	check("a platform build brings its signature", err == nil && w.Signature == "sig-abc")
	_, msi := e2eGet(t, w.DownloadURL, "GET", "")
	check("and downloads", string(msi) == "msi bytes 1.2.0")
	none, err := live.CheckForUpdate(ctx, "1.2.0", "", "")
	check("up to date: nothing offered", none == nil && err == nil)

	seat := func(id string) *Client {
		inst, _ := NewInstance("machine", strings.Repeat(id, 64))
		return client(e2eBase, liveKey, inst, NewMemoryStorage(nil))
	}
	other, third := seat("a"), seat("b")
	if _, err := other.Activate(ctx, "DEMO-SDK-0001", ""); err != nil {
		t.Fatal(err)
	}
	_, err = third.Activate(ctx, "DEMO-SDK-0001", "")
	check("the plan's 2 seats are enforced", e2eRefused(err, 409, ""))
	check("deactivating frees the seat", other.Deactivate(ctx) == nil)
	c, err := third.Activate(ctx, "DEMO-SDK-0001", "")
	check("freeing a seat lets another machine in", err == nil && c.Plan == "pro")

	status, _ := e2eGet(t, fmt.Sprintf("http://127.0.0.1:5191/admin/api/licenses/%d/revoke", ids.LicenseID), "POST", ids.ConsoleToken)
	check("revoked in the console", status == 200)
	check("re-check drops the revoked license", live.Revalidate(ctx) == RecheckDrop && live.Status().State == StateNone)
	_, statErr := os.Stat(file.Path)
	check("and the file is gone", errors.Is(statErr, os.ErrNotExist))
	_, err = live.Activate(ctx, "DEMO-SDK-0001", "")
	check("activating it again is refused", e2eRefused(err, 403, "revoked"))
}
