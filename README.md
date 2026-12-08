# Signet Go SDK

[Signet](https://signetzero.com/) licensing for Go apps: CLI tools, desktop apps (Wails, Fyne), servers and self-hosted
software. Activate a key, check it offline whenever you like, re-check it in the
background, free the seat, and find updates. One file, standard library only.

Setup, from the console to the first check, is in the [Go SDK guide](https://signetzero.com/docs/sdks/go-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. Tokens are verified with `crypto/ed25519`. Needs Go 1.22
or newer.

## Install

Add the module, or copy `signet.go` into a `signet` folder in your own module:

```
go get github.com/signetzero/signet-go@v1.0.0
```

## Quick start (a CLI or desktop app)

```go
package main

import (
	"context"
	"fmt"
	"path/filepath"

	"example.com/your-app/signet"
)

// In your code, never in a file or setting the user can edit.
const licensePublicKey = "<64 hex characters>"

func newLicense(dataDir string) (*signet.Client, error) {
	machine, err := signet.Machine(filepath.Join(dataDir, "install-id")) // a random ID kept in that file
	if err != nil {
		return nil, err
	}
	return signet.New(signet.Config{
		ServerURL: "https://api.example.com/t/your-account", // from the console (Settings)
		Product:   "my-app",                                  // the product's ID
		PublicKey: licensePublicKey,
		Instance:  machine,
		Storage:   signet.FileStorage{Path: filepath.Join(dataDir, "license.json")},
	})
}

func run(ctx context.Context, license *signet.Client, key string) {
	// Activation (a command, a dialog)
	if _, err := license.Activate(ctx, key, ""); err != nil {
		fmt.Println(err) // a sentence written for the user
	}

	// Whenever you need it: offline, instant
	status := license.Status() // active, grace, expired or none
	if license.HasEntitlement("pro") {
		// premium features
	}
	if status.State == signet.StateGrace {
		// show a renewal notice
	}

	// At startup or on a timer: only calls the server when a re-check is due
	license.RevalidateIfDue(ctx, 5)
}
```

`signet.Machine` creates a random ID on first run and sends its SHA-256: no hostnames,
MAC addresses or serials. A reinstall that loses the file counts as a new machine, so
call `license.Deactivate(ctx)` from your uninstall or "sign out" command. For something
served on a domain, use `signet.Domain(configuredURL)`: it reduces the URL to the bare
host the same way the server does. Pass the URL your app is configured with, never a
request's `Host` header (the visitor controls it).

A `Client` is safe for concurrent use. Every call that may reach the network takes a
`context.Context`; `Status` and `HasEntitlement` never do.

## A web app or self-hosted software

```go
func requirePro(license *signet.Client, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !license.HasEntitlement("pro") { // offline, instant
			http.Error(w, "This feature needs a Pro license.", http.StatusPaymentRequired)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A background goroutine, off the request path
func recheck(ctx context.Context, license *signet.Client) {
	for {
		license.RevalidateIfDue(ctx, 5)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
```

Make the instance with `signet.Domain(siteURL)`, where `siteURL` is the URL the
software is configured with.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `Status().Reason` says which step failed, and `VerifyToken`'s error is that `Reason`.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals, bad signatures and a cancelled context keep it, and
  a failed attempt is retried after 6 hours. The attempt is recorded before the call,
  so several processes starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The default
  HTTP client times out after 10 seconds and won't follow a redirect from HTTPS down to
  HTTP.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** Go's Ed25519 check refuses a non-canonical `S`.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```go
func checkUpdate(ctx context.Context, license *signet.Client, version string) {
	update, err := license.CheckForUpdate(ctx, version, "stable", "")
	if err != nil {
		fmt.Println(err) // the license can't get updates (expired, revoked)
		return
	}
	if update != nil {
		// update.DownloadURL is valid for 15 minutes: download right away
	}
}
```

Versions compare numerically (1.10.0 is newer than 1.9.2) and a pre-release sorts below
its release (2.0.0-beta is older than 2.0.0). A platform build is asked for with the
last argument, for example `CheckForUpdate(ctx, version, "stable", "linux-x86_64")`;
its `Signature` is yours to verify before installing.

## Where to keep the license

`FileStorage` writes JSON (mode 600) and replaces the file in one step, so a reader
never sees half a write. It holds the license key, so keep it with the app's private
data. The file has the same format as the Python and Rust SDKs'. To keep it elsewhere
(a database row, the system keychain), implement `Storage` (`Get`, `Set`, `Clear`);
`json.Marshal` and `signet.ParseStored` give the text to keep.

For a proxy or your own certificates, set `Config.HTTPClient` to your own
`*http.Client`.

## A note on native code

A compiled binary is harder to change than a script, but a user who patches it can
still remove any check. What this stops is the common case: a key shared between
machines, a refunded copy that keeps working, a copy installed past its seats. Keep the
public key in your code (not in a config file or setting the user can change), so
nobody can swap in their own and sign their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
go vet ./... && go test ./...
```

The tests run the kit's vectors (`testdata/test-vectors.json`, a copy of the kit's vectors),
check that an altered signature is refused, then drive the client against a scripted
server. Tested with Go 1.27 on Windows, and end to end against a running server: the
sandbox test keys, then a live license through update, download and revocation.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
