package slackbot

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/slack"
)

func TestParseRequestLine(t *testing.T) {
	var flows []jit.Requestable
	for _, n := range []string{"Orders DB acme-prod, read-only", "Orders DB acme-prod, write", "Cache (acme-prod)", "Logs for support", "Logs"} {
		flows = append(flows, jit.Requestable{WorkflowID: n, WorkflowName: n, MaxDuration: jit.Duration(2 * time.Hour)})
	}
	for _, c := range []struct {
		line, flow string
		dur        time.Duration
		reason     string
		complete   bool
	}{
		{"orders db acme-prod, WRITE for 1h because fix a row for bob because asked", "Orders DB acme-prod, write", time.Hour, "fix a row for bob because asked", true},
		{"cache for 30m because x", "Cache (acme-prod)", 30 * time.Minute, "x", true},
		{"Logs for support for 2h because x", "Logs for support", 2 * time.Hour, "x", true},
		{"logs for 2h because x", "Logs", 2 * time.Hour, "x", true},
		{"for support for 1h because x", "Logs for support", time.Hour, "x", true},
		{"logs for support because x", "Logs for support", 0, "x", false},
		{"acme-prod for 1h because x", "", time.Hour, "x", false}, // ambiguous
		{"orders for 1h because x", "", time.Hour, "x", false},    // ambiguous
		{"mysql for 1h because x", "", time.Hour, "x", false},
		{"cache for banana because x", "Cache (acme-prod)", 0, "x", false},
		{"cache for 1h 30m because x", "Cache (acme-prod)", 0, "x", false},
		{"cache for 30s because x", "Cache (acme-prod)", 0, "x", false},
		{"cache for 3h because x", "Cache (acme-prod)", 0, "x", false},
		{"cache because x", "Cache (acme-prod)", 0, "x", false},
		{"cache for 1h", "Cache (acme-prod)", time.Hour, "", false},
		{"for 1h because x", "", time.Hour, "x", false},
		{"because x", "", 0, "x", false},
	} {
		o := parseRequestLine(c.line, flows)
		got := ""
		if o.flow != nil {
			got = o.flow.WorkflowName
		}
		_, ok := o.complete()
		if got != c.flow || o.duration != jit.Duration(c.dur) || o.reason != c.reason || ok != c.complete {
			t.Errorf("%q: flow %q, duration %s, reason %q, complete %v (%v)", c.line, got, o.duration.Human(), o.reason, ok, o.problems)
		}
	}
}

// requestLine sends "/jit request ..." and returns the window once filled.
func (e *env) requestLine(t *testing.T, user, line string) string {
	t.Helper()
	n := len(e.fake.OpenedViews())
	e.fake.Send(slack.Command(user, "C0SREONCALL", "/jit", "request "+line))
	var s string
	waitFor(t, "the window filled", func() bool {
		vs := e.fake.OpenedViews()
		if len(vs) <= n {
			return false
		}
		b, _ := json.Marshal(vs[n])
		s = string(b)
		return !strings.Contains(s, "Loading")
	})
	return s
}

func (e *env) all() []*jit.AccessRequest {
	return e.svc.ListRequests(context.Background(), jit.ListFilter{Viewer: leo, Scope: jit.ScopeAll})
}

// Maya has one device: a clear line files straight away.
func TestOneLineRequest(t *testing.T) {
	e := newEnv(t, nil)
	if v := e.requestLine(t, "UMAYA", "kubernetes for 45m"); !strings.Contains(v, "Add a reason") {
		t.Errorf("no reason: %s", v)
	}
	if v := e.requestLine(t, "UMAYA", "mysql for 45m because look"); !strings.Contains(v, "No flow you can request") || !strings.Contains(v, `"initial_value":"look"`) {
		t.Errorf("unknown flow: %s", v)
	}
	if n := len(e.all()); n != 0 {
		t.Fatalf("%d requests filed", n)
	}
	if v := e.requestLine(t, "UMAYA", "kubernetes for 45m because look at pods"); !strings.Contains(v, "Request filed") {
		t.Fatalf("not filed: %s", v)
	}
	rs := e.all()
	if len(rs) != 1 || rs[0].TargetDeviceID != "nMAYA" || rs[0].Duration != jit.Duration(45*time.Minute) || rs[0].Reason != "look at pods" || rs[0].Requester.Via != jit.ViaSlack {
		t.Fatalf("requests = %+v", rs)
	}
}

// Sam has two devices: the form opens filled in, with no device picked.
func TestOneLineRequestNeverGuessesADevice(t *testing.T) {
	e := newEnv(t, nil)
	v := e.requestLine(t, "USAM", "kubernetes for 45m because look")
	for _, want := range []string{`"callback_id":"jit_request"`, "Pick which of your devices", `"initial_value":"look"`, `"value":"45m0s"`} {
		if !strings.Contains(v, want) {
			t.Errorf("form lacks %s: %s", want, v)
		}
	}
	// Flow and duration are filled in; the device is not.
	if n := strings.Count(v, `"initial_option"`); n != 2 {
		t.Errorf("%d pre-filled menus, want 2: %s", n, v)
	}
	if n := len(e.all()); n != 0 {
		t.Fatalf("%d requests filed", n)
	}
}
