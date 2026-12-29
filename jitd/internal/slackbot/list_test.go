package slackbot

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/slack"
)

// jitList sends /jit as user and returns the reply's blocks.
func (e *env) jitList(t *testing.T, user string) slack.Message {
	t.Helper()
	url := slack.CommandResponseURL("")
	n := len(e.fake.RepliesTo(url))
	e.fake.Send(slack.Command(user, "C0SREONCALL", "/jit", ""))
	waitFor(t, "the /jit answer", func() bool { return len(e.fake.RepliesTo(url)) == n+1 })
	return e.fake.RepliesTo(url)[n]
}

// told waits for the n-th private answer to user's clicks on the /jit list.
func (e *env) told(t *testing.T, user string, n int) string {
	t.Helper()
	url := slack.ListResponseURL(user)
	waitFor(t, "a private answer", func() bool { return len(e.fake.RepliesTo(url)) >= n })
	return e.fake.RepliesTo(url)[n-1].Text
}

func TestApproveFromList(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{Channel: "C0SREONCALL"})
	r := e.submit(t, maya)
	js := blocksJSON(e.jitList(t, "USAM"))
	for _, want := range []string{actionApprove, actionDecline, "http://jit/requests/" + r.ID} {
		if !strings.Contains(js, want) {
			t.Errorf("list lacks %q: %s", want, js)
		}
	}
	// A forged click by a non-approver is refused, privately.
	e.fake.Send(slack.ListClick("UMAYA", "C0PRIVATE", actionApprove, r.ID))
	if got := e.told(t, "UMAYA", 1); !strings.Contains(got, "Couldn't approve") {
		t.Errorf("maya was told %q", got)
	}
	if st := e.svc.Request(r.ID).Status; st != jit.StatusPending {
		t.Fatalf("status = %s, want pending", st)
	}
	e.fake.Send(slack.ListClick("USAM", "C0PRIVATE", actionApprove, r.ID))
	if got := e.told(t, "USAM", 1); !strings.Contains(got, "approved") {
		t.Errorf("sam was told %q", got)
	}
	if st := e.svc.Request(r.ID).Status; st != jit.StatusApproved {
		t.Fatalf("status = %s, want approved", st)
	}
	if n := len(e.fake.EphemeralPosts()); n != 0 {
		t.Errorf("chat.postEphemeral used %d times; the bot may not be in that channel", n)
	}
}

func TestListHasNoButtonsForBrowserOnly(t *testing.T) {
	e := newEnv(t, &jit.WorkflowSlack{BrowserOnly: true})
	e.submit(t, maya)
	if js := blocksJSON(e.jitList(t, "USAM")); strings.Contains(js, actionApprove) || strings.Contains(js, actionDecline) {
		t.Errorf("browser-only flow got buttons: %s", js)
	}
}

// Slack refuses a message with more than 50 blocks.
func TestListStaysWithinBlockLimit(t *testing.T) {
	e := newEnv(t, nil)
	for i := range 10 {
		w, err := e.svc.CreateWorkflow(jit.Workflow{Name: "flow " + string(rune('a'+i)), Attribute: "a" + string(rune('a'+i)),
			Requesters: []jit.Principal{"autogroup:member"}, Approvers: []jit.Principal{"group:sre"}, MaxDuration: jit.Duration(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		for _, who := range []jit.Identity{maya, {Login: "sam@example.com", DeviceID: "nSAM", DeviceName: "sam-mac"}} {
			if _, err := e.svc.Submit(context.Background(), who, jit.NewRequest{WorkflowID: w.ID, Reason: "x"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := len(e.jitList(t, "USAM").Blocks); n > 50 {
		t.Errorf("%d blocks", n)
	}
}
