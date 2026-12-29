package slackbot

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/slack"
)

func (e *env) approved(t *testing.T) *jit.AccessRequest {
	t.Helper()
	r := e.submit(t, maya)
	if w, err := e.svc.GetWorkflow(e.flow.ID); err == nil && w.Slack != nil && w.Slack.Channel != "" {
		// The card is only posted while the request is pending.
		waitFor(t, "posted", func() bool { return len(e.svc.Request(r.ID).Slack) == 1 })
	}
	r, err := e.svc.Approve(context.Background(), jit.Identity{Login: "sam@example.com", DeviceID: "nSAM"}, r.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRevokeFromCard(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL"})
	r := e.submit(t, maya)
	waitFor(t, "posted", func() bool { return len(e.fake.PostsTo("C0SREONCALL")) == 1 })
	ts := lastPost(t, e.fake, "C0SREONCALL").TS
	e.fake.Send(slack.Interactive("USAM", "C0SREONCALL", ts, actionApprove, r.ID))
	waitFor(t, "a Revoke button with a confirmation", func() bool {
		js := blocksJSON(lastPost(t, e.fake, "C0SREONCALL").Message)
		return strings.Contains(js, actionRevoke) && strings.Contains(js, `"confirm"`)
	})

	// Someone who is neither requester, approver nor admin, and someone who
	// can't be matched at all, are refused privately.
	e.fake.AddUser("UBOB", "bob@elsewhere.org", "Bob")
	e.fake.Send(slack.Interactive("UBOB", "C0SREONCALL", ts, actionRevoke, r.ID))
	waitFor(t, "bob refused", func() bool { return len(ephemerals(e.fake)) == 1 })
	if st := e.svc.Request(r.ID).Status; st != jit.StatusApproved {
		t.Fatalf("status = %s", st)
	}

	// The requester may.
	e.fake.Send(slack.Interactive("UMAYA", "C0SREONCALL", ts, actionRevoke, r.ID))
	waitFor(t, "revoked", func() bool { return e.svc.Request(r.ID).Status == jit.StatusRevoked })
	got := e.svc.Request(r.ID)
	if ev := got.Timeline[len(got.Timeline)-1]; ev.Type != "revoked" || ev.Via != jit.ViaSlack || ev.SlackUser != "T0FAKE/UMAYA" {
		t.Errorf("event = %+v", ev)
	}
	waitFor(t, "the card updated", func() bool {
		js := blocksJSON(lastPost(t, e.fake, "C0SREONCALL").Message)
		return !strings.Contains(js, actionRevoke) && strings.Contains(js, "Ended early by *maya@example.com* via Slack")
	})
}

// A tailnet member who is not requester, approver or admin can't revoke.
func TestStrangerCannotRevoke(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL"})
	r, err := e.svc.Submit(context.Background(), agent, jit.NewRequest{WorkflowID: e.flow.ID, Duration: jit.Duration(time.Hour), Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Approve(context.Background(), jit.Identity{Login: "sam@example.com", DeviceID: "nSAM"}, r.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.fake.Send(slack.ListClick("UMAYA", "C0SREONCALL", actionRevoke, r.ID))
	if got := e.told(t, "UMAYA", 1); !strings.Contains(got, "only the requester, an approver or an admin") {
		t.Errorf("told %q", got)
	}
	if st := e.svc.Request(r.ID).Status; st != jit.StatusApproved {
		t.Fatalf("status = %s", st)
	}
}

func TestRevokeFromList(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL"})
	r := e.approved(t)
	if js := blocksJSON(e.jitList(t, "UMAYA")); !strings.Contains(js, actionRevoke) {
		t.Fatalf("no Revoke: %s", js)
	}
	e.fake.Send(slack.ListClick("UMAYA", "C0SREONCALL", actionRevoke, r.ID))
	if got := e.told(t, "UMAYA", 1); !strings.Contains(got, "You revoked") {
		t.Errorf("told %q", got)
	}
	if st := e.svc.Request(r.ID).Status; st != jit.StatusRevoked {
		t.Fatalf("status = %s", st)
	}
}

func TestBrowserOnlyRefusesRevoke(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL", BrowserOnly: true})
	r := e.approved(t)
	if js := blocksJSON(e.jitList(t, "UMAYA")); strings.Contains(js, actionRevoke) {
		t.Errorf("list has Revoke: %s", js)
	}
	waitFor(t, "the card updated", func() bool {
		return strings.Contains(blocksJSON(lastPost(t, e.fake, "C0SREONCALL").Message), "Approved by")
	})
	if js := blocksJSON(lastPost(t, e.fake, "C0SREONCALL").Message); strings.Contains(js, actionRevoke) {
		t.Errorf("card has Revoke: %s", js)
	}
	// A stale button is refused, and so is the service itself.
	e.fake.Send(slack.ListClick("UMAYA", "C0SREONCALL", actionRevoke, r.ID))
	if got := e.told(t, "UMAYA", 1); !strings.Contains(got, "browser only") {
		t.Errorf("told %q", got)
	}
	slackMaya := jit.Identity{Login: maya.Login, Via: jit.ViaSlack}
	if _, err := e.svc.Revoke(context.Background(), slackMaya, r.ID, ""); err == nil {
		t.Fatal("the service let a Slack identity revoke a browser-only flow")
	}
	if st := e.svc.Request(r.ID).Status; st != jit.StatusApproved {
		t.Fatalf("status = %s", st)
	}
	if _, err := e.svc.Revoke(context.Background(), maya, r.ID, ""); err != nil {
		t.Fatal(err)
	}
}
