# wan-ingress — design record (issue #38)

A single static Go binary: a thin WAN-facing front that resolves arbitrary
inbound names into **agreed** cluster addresses and namespaces, and forwards
only through a signed border. It does not route by guessing.

## The frame: do / know / see

| | |
| --- | --- |
| **do** | accept HTTP on an address, parse a name, resolve it by agreement, sign and forward one request to the agreed border, expose health/status, renew its registry name, reload policy on SIGHUP |
| **know** | the operator-supplied agreements (id, aliases, namespace, border address), the WAN token, the border signing key, the smoke-alarm registry URL |
| **see** | inbound decisions (`forward`, `quarantine` + typed reason), `/status` counters, a registration lease in the lab's isotope registry, the border's own record of what it received, and the smoke-alarm/adhd light derived from `/mcp` |

No node reports on itself: the binary publishes counters and a probe surface,
but a smoke-alarm target and an adhd light must do the judging. The counters are
the evidence a separate process reads, not a claim of health.

## Why these decisions

The ticket asked for a resolver that "accepts pretty much everything". Two
refuted presumptions made that unsafe as written; the user resolved both on
issue #38 before code was written:

1. **WAN front → lab border.** The public side has a thin admission model; the
   lab's isotope rungs and BAML border stay the authority inside. A caller
   cannot name an arbitrary destination.
2. **Accept all, quarantine unknowns.** Parsing is total, but forwarding needs
   an agreement. Unknown/ambiguous/malformed inputs get a typed refusal; ids
   and addresses come from the agreement file only.

The lab's own vocabulary forced this: ids are agreed, never synthesised
(`lab-safety/lab/baml/SKILL.md`); an address is a claim
(`lab-safety/lab/ADDRESSING.md`); and lab-safety is the policy gate — no proxy
path is live without its sign-off (lab-safety `README.md`).

## Configuration (minimal, fail-closed)

| flag | default | meaning |
| --- | --- | --- |
| `-config` | *empty* | JSON config file; every policy field below can live here. Unknown keys are refused |
| `-addr` | `127.0.0.1:8443` | bind address. `0.0.0.0` is a bind, never a destination; bind wider only explicitly |
| `-agreements` | *empty* | JSON file of agreed mappings; with none, every name is `unknown` |
| `-token` | *empty* | bearer token for WAN admission; with none, every caller is `untrusted` |
| `-border-key` | *empty* | HMAC key for the signed border envelope; with none, forwarding is `border_unconfigured` |
| `-smoke-alarm` | *empty* | registry URL; when set, register by name as `wan-ingress` (same shape as `lab/workspaces/advertise.go`) |
| `-heartbeat` | `1m` | renewal interval for the registration lease; deliberately inside smoke-alarm's 5m TTL |

A config file is the normal install; flags override it only when explicitly set:

```json
{
  "addr": "127.0.0.1:8443",
  "agreements": "/etc/lab/wan-ingress/agreements.json",
  "token": "…",
  "border_key": "…",
  "smoke_alarm": "http://127.0.0.1:18080"
}
```

The agreement file is unchanged:

```json
{
  "agreements": [
    {
      "id": "workspace-42",
      "namespace": "session-42",
      "border": "http://127.0.0.1:19100/cluster",
      "aliases": ["42", "workspace-42", "ws42"],
      "rung": 2
    }
  ]
}
```

Empty defaults are intentional: out of the box the process serves health and
status and refuses everything else. It becomes useful one file and two secrets
later, not one dangerous default earlier.

**SIGHUP reloads policy in place.** The new config and agreements are read and
built off to the side, then swapped atomically; a bad file logs and keeps the
last good policy. Counters survive the swap, so the monitor does not forget what
it saw. The listener and registry name never move.

## Surface

- `GET /healthz` → `200 ok` (needs no configuration)
- `GET /readyz` → `200 ready` when agreements, token and border key are set;
  `503 not ready` otherwise
- `GET /resolve?name=<raw>` → `200` with the agreed route, or `422` with a typed
  refusal (`malformed`, `unknown`, `ambiguous`)
- `POST /forward?name=<raw>` → signed border forwarding, or `422` with a typed
  refusal (`border_unconfigured` included); a caller-supplied address header is
  ignored
- `GET /status` → counters, including `quarantined` by reason
- `POST /mcp` → the smoke-alarm probe surface (JSON-RPC): `initialize`,
  `ingress/status`, and `notifications/initialized`

### What the monitor sees

The lab's monitor is a smoke-alarm target, declared in
[`configs/wan-ingress-alarm.yaml`](../../configs/wan-ingress-alarm.yaml). It
probes `POST /mcp` with a JSON-RPC handshake and requires `ingress/forward` in
`min_capabilities`. The front advertises that capability **only after at least
one agreed request has actually crossed the signed border**. So:

| state | alarm | adhd light | meaning |
| --- | --- | --- | --- |
| answers but has never forwarded | degraded | **yellow** | defensive: alive, no agreed traffic yet |
| has forwarded | healthy | **green** | agreed route is live |
| process is down | unhealthy/regression | **red** | probe fails after a previous healthy state |

A stopped process is judged by the monitor, not by itself. `harness/spike.sh`
drives the real smoke-alarm and adhd spin harnesses through that whole
`dark → yellow → green → red` sequence and asserts every hop.

The monitor does not hold the ingress URL either. In the harness, both the probe
and the data-plane call go through [`harness/proxy`](../../harness/proxy/),
which resolves the isotope name `wan-ingress` from the registry — the shape a
seed-42 invite ultimately takes — before forwarding. The listener URL is a
binding, not an address; no visitor carries it.

Admission runs before resolution: a caller without the token gets `403
untrusted` and learns no route. A name is parsed once (a single percent-decode,
bounded length, UTF-8 and control-character checks), lower-cased and used only
as a lookup key. The route's address is copied from the agreement.

The signed envelope is HMAC-SHA256 over method, path, namespace, a SHA-256 of
the body and a timestamp; the border can verify intent and freshness without
the WAN front being able to choose a destination.

## Build and install (lightweight, multi-OS)

Pure standard library in the binary; the isotope dependency is test-only (the
spec gate). Cross-compile with `CGO_ENABLED=0`, so each artifact is one static
file:

```sh
./scripts/build-wan-ingress.sh          # darwin/linux × amd64/arm64 + SHA-256SUMS
```

Install is copying one file and writing one JSON config plus its agreement file.
No runtime and no sidecar. For crash recovery, install it under the host's own
supervisor — the binary does not restart itself:

```sh
BINARY=/path/to/wan-ingress CONFIG=/path/to/config.json \
  ./scripts/install-wan-ingress.sh
```

That writes a launchd `LaunchAgents` plist (`RunAtLoad` + `KeepAlive`) on macOS
or a systemd user unit (`Restart=always`) on Linux. `SIGTERM`/`SIGINT` drain the
listener and send the registry a delete; a hard crash leaves the lease to expire
and lets the supervisor bring the process back.

The registry name is a lease, not a label: it is renewed every `-heartbeat`
while serving, a delete is attempted on clean shutdown, and the TTL expires it
on a crash. A failed beat is logged and retried, never fatal — a registry outage
cannot take the front down. smoke-alarm has no delete route yet
([smoke-alarm#112](https://github.com/james-gibson/smoke-alarm/issues/112)), so
the delete is best-effort and the 5m TTL is the authority until that lands.

## Verification

- `features/wan-ingress.feature` is the origin (isotope
  `GBcFWtOHS-vATnxi4dpiILyggRECufP3MrlYkVMuGSs`, 26 parts); `go test
  ./internal/ingress` inverts it with `httptest`, including the capturing
  border, the probe handshake, the registry lease, and the reload switch.
- `harness/spike.sh` is the rung-2 check: the lab's own smoke-alarm and
  adhd judge the transitions over the wire.
- Seven `testing.F` targets: `FuzzResolveName`, `FuzzQuarantineContract`,
  `FuzzBorderForward`, `FuzzCanonicalize`, `FuzzRouteStart`, `FuzzShapeAdmission`,
  `FuzzConfig`. The last two cover the parsers that landed after the suite was
  frozen: the carried `X-Lab-Route-Start` and the declared `X-Lab-Shape`. Neither
  header reaches the other five targets, which build a `Server` with `Shapes`,
  `Peers` and `Terminator` unset and set no shape header, so they resolve every
  admission question through a nil guard rather than fuzzing it.
  `FuzzShapeAdmission` distinguishes the two shape promises: a *declared* class
  must cover the body it carries, while an *inferred* body larger than every class
  is admitted by the widest one as the catch-all. Conflating them is not a product
  bug, and an oracle that does will report one.
  [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)
  runs a 30s smoke per target on every PR, a 10m weekly run per target on Linux,
  and the static cross-build. Crashers become
  `testdata/fuzz/` regressions and update the feature, not just the code — the
  `"0 ."` non-idempotence and the `%25` reparse failure found by
  `FuzzCanonicalize` are the first two examples. Only a real crasher belongs in
  `testdata/fuzz/`: an input that fails a badly written oracle is a test bug, and
  filing it as a regression pins the wrong behaviour forever.

## The address plane is a separate process

`wan-ingress` deliberately knows nothing about seed, DNS, mDNS or slots. The
production-capable invite plane ships from
[lezz.go](https://github.com/james-gibson/lezz.go) as `cmd/seed-invite`: it
resolves isotope names, requires a signed one-shot rotational expectation, and
only then forwards an ordinary call to this binary. DNS and mDNS are transports
for that announcement; the seed-scoped HMAC and the tick window are the
authority. A node one tick ahead publishes `N+1` while peers are on `N`, and the
monitor's `/challenge` confirms the rotation when their tick catches up.

This keeps the boundary clean: seed sets addresses, the invite plane narrows
which visitor is plausible, and the agreement plus HMAC-signed border still
decides what may cross. The feature file and its isotope identity are unchanged.
