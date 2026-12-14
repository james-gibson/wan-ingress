package ingress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const fuzzBorder = "http://127.0.0.1:19100/cluster"

func fuzzResolver(t *testing.T) *Resolver {
	t.Helper()
	res, err := LoadAgreements(strings.NewReader(
		`{"agreements":[{"id":"workspace-42","namespace":"session-42","border":"` + fuzzBorder + `","aliases":["42"]}]}`))
	if err != nil {
		t.Fatalf("load fuzz agreements: %v", err)
	}
	return res
}

// FuzzResolveName: every input maps to a route from the agreement, or to a
// typed refusal with no route. It is total, deterministic and non-synthesizing.
func FuzzResolveName(f *testing.F) {
	for _, seed := range []string{"42", "WS42", "nowhere", "localhost", "0.0.0.0", "::1", "a/../b", "%2e%2e", "%00", "", strings.Repeat("a", MaxNameBytes+1)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			t.Skip()
		}
		first := fuzzResolver(t).Resolve(raw)
		second := fuzzResolver(t).Resolve(raw)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("resolution is not deterministic: %+v / %+v", first, second)
		}
		switch first.Decision {
		case "forward":
			if first.Reason != "" || first.Route == nil {
				t.Fatalf("forward without a clean route: %+v", first)
			}
			if first.Route.Address != fuzzBorder || first.Route.Namespace != "session-42" {
				t.Fatalf("route was synthesized: %+v", first.Route)
			}
		case "quarantine":
			if first.Reason == "" || first.Route != nil {
				t.Fatalf("refusal without a typed reason or with a route: %+v", first)
			}
		default:
			t.Fatalf("unknown decision %q", first.Decision)
		}
	})
}

// FuzzQuarantineContract: a refusal always has a reason, carries no route, and
// lands in exactly one counter bucket on the status surface.
func FuzzQuarantineContract(f *testing.F) {
	for _, seed := range []string{"nowhere", "%00", "42", "..", "ambiguous"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			t.Skip()
		}
		decision := fuzzResolver(t).Resolve(raw)
		if decision.Decision != "quarantine" {
			return // the forwarding contract is covered by FuzzBorderForward
		}
		if decision.Reason == "" || decision.Route != nil {
			t.Fatalf("bad quarantine: %+v", decision)
		}
		observer := NewObserver()
		observer.Record(decision)
		recorder := httptest.NewRecorder()
		observer.ServeStatus(false, recorder, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
		var counts statusBody
		if err := json.Unmarshal(recorder.Body.Bytes(), &counts); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if counts.Quarantined[decision.Reason] != 1 {
			t.Fatalf("status %+v does not show one %s quarantine", counts, decision.Reason)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// FuzzBorderForward: even when a caller supplies a destination header, the
// only request that can be emitted goes to the agreed border, signed.
func FuzzBorderForward(f *testing.F) {
	f.Add("42", "http://attacker.invalid")
	f.Add("nowhere", "http://attacker.invalid")
	f.Add("%00", "http://attacker.invalid")
	f.Fuzz(func(t *testing.T, rawName, callerAddress string) {
		if len(rawName) > 1024 || len(callerAddress) > 1024 {
			t.Skip()
		}
		var mu sync.Mutex
		type sent struct{ target, signature string }
		var captured []sent
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			mu.Lock()
			captured = append(captured, sent{target: req.URL.String(), signature: req.Header.Get("X-Lab-Signature")})
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK, Status: "200 OK",
				Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: req,
			}, nil
		})}
		server := &Server{
			Resolver:  fuzzResolver(t),
			Forwarder: &Forwarder{Client: client, BorderKey: []byte("secret")},
			Token:     "token",
			Observer:  NewObserver(),
		}
		req := httptest.NewRequest(http.MethodPost, "/forward?name="+url.QueryEscape(rawName), strings.NewReader("payload"))
		req.Header.Set("Authorization", "Bearer token")
		req.Header.Set("X-Lab-Address", callerAddress)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)

		mu.Lock()
		seen := append([]sent(nil), captured...)
		mu.Unlock()
		if recorder.Code == http.StatusOK {
			if len(seen) != 1 {
				t.Fatalf("expected one forwarded request, got %d", len(seen))
			}
			if !strings.HasPrefix(seen[0].target, fuzzBorder+"/namespace/session-42/name/") {
				t.Fatalf("destination escaped the agreement: %q", seen[0].target)
			}
			if len(seen[0].signature) != 64 {
				t.Fatalf("request was not signed: %q", seen[0].signature)
			}
			return
		}
		if len(seen) != 0 {
			t.Fatalf("forwarded a quarantined request: %+v", seen)
		}
	})
}

// FuzzCanonicalize: the parser never truncates, invents structure, or changes
// a canonical name on a second pass.
func FuzzCanonicalize(f *testing.F) {
	for _, seed := range []string{"42", "%34%32", "WS42", "a/b", string([]byte{0}), strings.Repeat("a", MaxNameBytes+1)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			t.Skip()
		}
		canonical, err := ParseName(raw)
		if err != nil {
			return
		}
		if canonical == "" || len(canonical) > MaxNameBytes || canonical != strings.ToLower(canonical) ||
			strings.ContainsAny(canonical, "/\\") || strings.Contains(canonical, "..") || hasControl(canonical) {
			t.Fatalf("non-canonical name %q from %q", canonical, raw)
		}
		again, err := ParseName(canonical)
		if err != nil || again != canonical {
			t.Fatalf("ParseName is not idempotent: %q -> %q (%v)", canonical, again, err)
		}
	})
}

// FuzzRouteStart: the carried route start is caller-supplied bytes. Whatever it
// holds, RouteStart either dissolves with the typed error or returns a start that
// is parseable, not in the future, and within the span. It never panics and never
// returns a nil error with a garbage start.
func FuzzRouteStart(f *testing.F) {
	f.Add("", int64(0), int64(15000))
	f.Add("9223372036854775807", int64(0), int64(15000))
	f.Add("0", int64(0), int64(15000))
	f.Add("-1", int64(0), int64(15000))
	f.Add("abc", int64(0), int64(15000))
	f.Add("18446744073709551616", int64(0), int64(15000))
	f.Fuzz(func(t *testing.T, carried string, nowMS int64, spanMS int64) {
		if len(carried) > 4096 {
			t.Skip()
		}
		now := time.UnixMilli(nowMS)
		span := time.Duration(spanMS) * time.Millisecond
		start, err := RouteStart(carried, now, span)
		if err != nil {
			if !errors.Is(err, ErrRouteDissolved) {
				t.Fatalf("dissolved with a non-typed error: %v", err)
			}
			if start != 0 {
				t.Fatalf("dissolved route still carried a start: %d", start)
			}
			return
		}
		// accepted: the start must be a valid millisecond instant within the span
		if start > nowMS {
			t.Fatalf("accepted a future start %d > now %d", start, nowMS)
		}
		if nowMS-start > spanMS && spanMS >= 0 {
			t.Fatalf("accepted a start %d older than the span %d (age %d)", start, spanMS, nowMS-start)
		}
		if carried != "" {
			parsed, perr := strconv.ParseInt(carried, 10, 64)
			if perr != nil {
				t.Fatalf("accepted an unparseable carried start %q", carried)
			}
			if parsed != start {
				t.Fatalf("accepted carried %q as start %d", carried, start)
			}
		}
	})
}

// FuzzShapeAdmission: the declared class is a caller-supplied claim, checked
// against a grant. The set is built grant-valid on purpose: VerifyGrant refuses an
// empty class, a non-positive bound and a duplicated class, so a finding in any
// other state would only report that NewShapeSet trusts its caller — which is
// true, and not reachable from a verified grant. A claim either resolves to a
// configured class that covers the body or is refused with a typed error; and a
// class never carries more in flight than it grants.
func FuzzShapeAdmission(f *testing.F) {
	f.Add("small", int64(1024), "small", "bulk", int64(4096), int64(1<<20), int64(2))
	f.Add("bulk", int64(1024), "small", "bulk", int64(4096), int64(1<<20), int64(2))
	f.Add("small", int64(1<<21), "small", "bulk", int64(4096), int64(1<<20), int64(2))
	f.Add("", int64(-1), "small", "bulk", int64(4096), int64(1<<20), int64(1))
	f.Add("nope", int64(0), "small", "bulk", int64(4096), int64(1<<20), int64(1))
	// The catch-all case, pinned as a seed because a fuzz run on CI found it and
	// the old oracle called it a bug: an undeclared body larger than every class
	// belongs to the widest class. narrow "0" + wideExtra 1MiB gives the wide class
	// 1052672 bytes, and this 2MiB body must still be admitted by it.
	f.Add("", int64(2097152), "0", "0", int64(4096), int64(1<<20), int64(1))
	f.Fuzz(func(t *testing.T, declared string, bodyLen int64, narrowName string, wideName string, narrowMax int64, wideExtra int64, conns int64) {
		if len(declared) > 1024 || len(narrowName) > 1024 || len(wideName) > 1024 {
			t.Skip()
		}
		narrow := grantClass(narrowName, "small")
		wide := grantClass(wideName, "bulk")
		if wide == narrow {
			wide = narrow + "-wide" // a duplicated class is refused, so it cannot reach here
		}
		lo := grantBound(narrowMax, 1, 1<<20)
		hi := lo + grantBound(wideExtra, 1, 1<<20) // strictly wider, or the classes collapse
		set := NewShapeSet([]ShapeLimit{
			{Class: narrow, MaxBytes: lo, MaxConns: 1},
			{Class: wide, MaxBytes: hi, MaxConns: grantConns(conns)},
		})
		if set == nil {
			t.Fatal("NewShapeSet dropped a non-empty grant")
		}
		// Classify's "smallest class that covers the body" promise depends on the
		// grant being ordered, whatever order it arrived in.
		if ordered := set.Limits(); ordered[0].MaxBytes > ordered[1].MaxBytes {
			t.Fatalf("NewShapeSet did not order the grant: %d before %d", ordered[0].MaxBytes, ordered[1].MaxBytes)
		}

		limit, err := set.Decide(declared, bodyLen)
		if err != nil {
			if !errors.Is(err, ErrShapeUnknown) && !errors.Is(err, ErrShapeMismatch) {
				t.Fatalf("untyped shape refusal for %q/%d: %v", declared, bodyLen, err)
			}
			return
		}
		if limit.Class != narrow && limit.Class != wide {
			t.Fatalf("admitted class %q, which the grant does not carry", limit.Class)
		}
		// Declaring a class too small for the body is the hostile-client case the
		// header exists to close: a claim must cover what it carries. That promise
		// is declared-only. Size inference promises something different — a body
		// larger than every class still lands in the widest one as the catch-all,
		// so it must not be held to covering the body.
		if declared != "" && bodyLen >= 0 && limit.MaxBytes < bodyLen {
			t.Fatalf("declared class %q covers %d bytes but admitted a body of %d", limit.Class, limit.MaxBytes, bodyLen)
		}
		// The other half of the inference promise, asserted rather than assumed: an
		// undeclared body bigger than every class takes the widest, never a
		// narrower budget that cannot hold it.
		if declared == "" && bodyLen > hi && limit.Class != wide {
			t.Fatalf("a %d-byte body larger than every class took %q, not the widest %q", bodyLen, limit.Class, wide)
		}
		// Declaring the class your body already belongs to must not buy a different
		// budget than size inference alone would have chosen.
		if inferred := set.Classify(bodyLen); inferred.Class == declared && inferred.MaxBytes != limit.MaxBytes {
			t.Fatalf("declared %q resolved to %d bytes, size alone resolved it to %d", declared, limit.MaxBytes, inferred.MaxBytes)
		}
		// A chunked body carries no length to check, so it must land in the widest
		// class instead of slipping into the tight one.
		if declared == "" && bodyLen < 0 && limit.Class != wide {
			t.Fatalf("an unshaped chunked body took class %q, not the widest %q", limit.Class, wide)
		}

		// The budget is the whole point of the shape: never more than MaxConns
		// slots, and every taken slot handed back.
		var releases []func()
		for i := 0; i <= limit.MaxConns; i++ {
			release, ok := set.Take(limit)
			if !ok {
				break
			}
			if release == nil {
				t.Fatal("Take admitted with a nil release")
			}
			releases = append(releases, release)
		}
		if len(releases) > limit.MaxConns {
			t.Fatalf("class %q granted %d slots, admitted %d", limit.Class, limit.MaxConns, len(releases))
		}
		for _, release := range releases {
			release()
		}
		if inflight := set.InFlight(); inflight[limit.Class] != 0 {
			t.Fatalf("class %q leaked %d slots after release", limit.Class, inflight[limit.Class])
		}
	})
}

// grantClass keeps a fuzzed class name inside the domain a grant may carry:
// VerifyGrant refuses an empty class, so the front can never be handed one.
func grantClass(name, fallback string) string {
	if name == "" {
		return fallback
	}
	return name
}

// grantBound keeps a fuzzed bound positive. VerifyGrant refuses max_bytes and
// max_conns of zero or less; NewShapeSet itself does not check, and a negative
// max_conns panics in makechan — a caller that skipped verification is the only
// way to get there, so the target stays on the verified side of that line.
func grantBound(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func grantConns(v int64) int {
	return int(grantBound(v, 1, 4))
}

// FuzzConfig: arbitrary agreement bytes either fail loudly or produce routes
// whose addresses are usable http(s) URLs; no key means no forwarding.
func FuzzConfig(f *testing.F) {
	f.Add([]byte(`{"agreements":[]}`))
	f.Add([]byte(testAgreement))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			t.Skip()
		}
		resolver, err := LoadAgreements(bytes.NewReader(data))
		if err != nil {
			return
		}
		for _, name := range []string{"42", "nowhere", "%00"} {
			decision := resolver.Resolve(name)
			if decision.Decision == "forward" {
				if decision.Route == nil || decision.Route.Address == "" || decision.Route.Namespace == "" {
					t.Fatalf("incomplete route: %+v", decision)
				}
				u, err := url.Parse(decision.Route.Address)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					t.Fatalf("unusable border address: %q", decision.Route.Address)
				}
				continue
			}
			if decision.Reason == "" || decision.Route != nil {
				t.Fatalf("bad refusal: %+v", decision)
			}
		}
		if _, err := (&Forwarder{}).Forward(context.Background(),
			Route{Address: fuzzBorder, Namespace: "session-42"}, "42", []byte("x")); !errors.Is(err, ErrBorderUnconfigured) {
			t.Fatalf("forward without a key returned %v", err)
		}
	})
}
