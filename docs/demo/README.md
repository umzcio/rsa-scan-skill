# Demo inventory

Everything here is synthetic. It exists so the README screenshots and the
first quick-start command can be reproduced without scanning a real machine.

| Path | What it is |
|---|---|
| `app/` | A small fake project (Python, Java, TypeScript and Go services, nginx, sshd and Terraform configs, dependency manifests, a self-signed certificate for `api.example.com`). No private keys. `app/services/gateway/go.mod` makes that directory its own module, so `go build ./...` and `go test ./...` never compile it. |
| `gen/` | The generator. It takes a code-only scan of `app/` and adds the synthetic machine (`demo-host`, Linux), local findings (`/home/demo/.ssh`, `/etc/nginx/certs`, three `Example ... Root` trust-store certificates), live findings (`api.example.com`, `www.example.org`, the RFC 5737 addresses `192.0.2.10` and `192.0.2.20`) and coverage gaps. It also writes a baseline dated one month earlier. |
| `demo.cbom.json` | The demo inventory (CycloneDX 1.6). |
| `demo-baseline.cbom.json` | The baseline: 2 findings fixed since, 3 new. |
| `review.json` | A review sidecar: one false positive, classical-fallback notes, a data-lifetime note and one finding added by hand. |

`go test ./docs/...` checks that the committed CBOMs match a fresh scan of
`app/` run through the generator, and that the report builds and renders
from them under both profiles.

## Regenerating

Run from the repository root. `$out` is any scratch directory outside the
repository.

```sh
out="$(mktemp -d)"
go build -o "$out/rsa-scan" ./cmd/rsa-scan

# 1. Scan the fake project (code surface only).
"$out/rsa-scan" scan --code docs/demo/app -o "$out/code.cbom.json"

# 2. Add the synthetic machine, local and live findings; write both CBOMs.
go run ./docs/demo/gen "$out/code.cbom.json" docs/demo/demo.cbom.json docs/demo/demo-baseline.cbom.json

# 3. Render the report. Finding IDs are stable, so review.json still applies;
#    if you change app/ or gen/, update the IDs in review.json to match.
"$out/rsa-scan" report docs/demo/demo.cbom.json --review docs/demo/review.json \
  --baseline docs/demo/demo-baseline.cbom.json -o "$out/demo-report.html"

go test ./docs/...
```

Each run gives the CBOMs a new random serial number; the findings and their
IDs stay the same.

## Screenshots

Serve the report from loopback (some browsers restrict `file://`):

```sh
(cd "$out" && python3 -m http.server 8766 --bind 127.0.0.1)
```

Then take both screenshots in a browser context with a 1440×900 viewport,
the light color scheme and the UTC time zone, so no local time zone shows in
the "Scanned" and "Report built" times. With Playwright:

```js
const ctx = await browser.newContext({
  viewport: { width: 1440, height: 900 }, colorScheme: 'light',
  timezoneId: 'UTC', locale: 'en-US',
});
const page = await ctx.newPage();
await page.goto('http://127.0.0.1:8766/demo-report.html');
await page.screenshot({ path: 'docs/images/report-overview.png' });

// Detail panel: the Terraform KMS finding, with the findings table in view.
await page.locator('tr[data-i="2"]').click();
await page.evaluate(() => {
  document.getElementById('findings-title').scrollIntoView({ block: 'start' });
  window.scrollBy(0, -24);
});
await page.screenshot({ path: 'docs/images/report-detail.png' });
```

Before committing, check that nothing from your machine reached the
outputs (no output means clean):

```sh
grep -l -e "$(hostname)" -e "$HOME" -e /Users/ docs/demo/*.json "$out/demo-report.html"
```

Keep each PNG under 400 KB, and make sure no tool folder (for example
`.playwright-mcp/`) is left in the repository.
