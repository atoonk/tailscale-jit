package slackbot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"github.com/atoonk/tailscale-jit/jitd/internal/slack"
)

// Action IDs on the request message's buttons.
const (
	actionApprove = "jit_approve"
	actionDecline = "jit_decline"
	actionOpen    = "jit_open"
	actionRevoke  = "jit_revoke"
	// actionRequestForm is the Request button in /jit's command list.
	actionRequestForm = "jit_request_form"
	declineView       = "jit_decline"
	reasonBlock       = "reason"
	reasonInput       = "reason"
)

// renderInput is what a request message is made of.
type renderInput struct {
	R       *jit.AccessRequest
	W       *jit.Workflow // nil if the flow is gone
	URL     string        // the request's page
	Mention string        // the requester's Slack user ID, if known
	Counted int           // valid votes so far
	Buttons bool          // Approve and Decline, for a pending request
	Revoke  bool          // Revoke, for an approved or scheduled one
}

// render builds the Slack message for a request. It is the same in the
// channel and in direct messages, and it is rebuilt from the request every
// time, so it always shows where the request is now.
func render(in renderInput) slack.Message {
	r := in.R
	who := esc(r.Requester.Actor())
	if r.Requester.DisplayName != "" && !r.Requester.Tagged() {
		who = esc(r.Requester.DisplayName) + " (" + esc(r.Requester.Login) + ")"
	}
	if in.Mention != "" {
		who += " <@" + in.Mention + ">"
	}
	device := r.Requester.DeviceName
	if device == "" {
		device = r.TargetDeviceID
	}

	var blocks []slack.Block
	blocks = append(blocks, slack.Section(slack.Mrkdwn(fmt.Sprintf("%s *Access request · <%s|%s>*\n%s asks for *%s* of access from `%s`.",
		statusEmoji(r), in.URL, esc(r.WorkflowName), who, r.Duration.Human(), esc(device)))))
	blocks = append(blocks, slack.Section(slack.Mrkdwn(quote(r.Reason))))

	var fields []slack.Text
	if len(r.Resources) > 0 {
		var names []string
		for _, res := range r.Resources {
			names = append(names, "`"+esc(res.Name)+"`")
		}
		fields = append(fields, slack.Mrkdwn("*Gives access to*\n"+strings.Join(names, ", ")))
	}
	fields = append(fields, slack.Mrkdwn("*Status*\n"+statusLine(r, in.Counted)))
	blocks = append(blocks, slack.Fields(fields...))

	ctx := []slack.Text{slack.Mrkdwn(fmt.Sprintf("`%s` · requested %s", r.ID, slackTime(r.CreatedAt)))}
	if r.Status == jit.StatusPending && in.W != nil && in.W.Slack != nil && in.W.Slack.BrowserOnly {
		ctx = append(ctx, slack.Mrkdwn("This flow is approved in the browser only."))
	}
	blocks = append(blocks, slack.Context(ctx...))

	open := slack.LinkButton(actionOpen, "Open", in.URL)
	if in.Buttons && r.Status == jit.StatusPending {
		blocks = append(blocks, slack.Actions("jit_actions",
			slack.Button(actionApprove, "Approve", r.ID, "primary"),
			slack.Button(actionDecline, "Decline", r.ID, "danger"),
			open))
	} else if in.Revoke && revocable(r) {
		blocks = append(blocks, slack.Actions("jit_actions", revokeButton(r), open))
	} else {
		blocks = append(blocks, slack.Actions("jit_actions", open))
	}
	return slack.Message{
		Text:   fmt.Sprintf("Access request from %s: %s (%s)", r.Requester.Actor(), r.WorkflowName, r.Status),
		Blocks: blocks,
	}
}

// revocable says whether r is in a state Revoke ends.
func revocable(r *jit.AccessRequest) bool {
	return r.Status == jit.StatusApproved || r.Status == jit.StatusScheduled
}

func revokeButton(r *jit.AccessRequest) slack.Element {
	// Confirm text is capped at 300 characters.
	return slack.Button(actionRevoke, "Revoke", r.ID, "danger").Confirm("Revoke access?",
		oneLine(r.WorkflowName, 120)+" for "+oneLine(r.Requester.Actor(), 80)+" ends now. This can't be undone.", "Revoke")
}

// revokeFor says whether Slack offers Revoke on a flow's requests. Unlike
// buttonsFor, a disabled flow's access can still be ended.
func revokeFor(w *jit.Workflow) bool {
	return w != nil && (w.Slack == nil || !w.Slack.BrowserOnly)
}

// buttonsFor says whether a request's message gets Approve and Decline.
func buttonsFor(w *jit.Workflow) bool {
	return w != nil && !w.Disabled && (w.Slack == nil || !w.Slack.BrowserOnly)
}

func statusEmoji(r *jit.AccessRequest) string {
	switch r.Status {
	case jit.StatusPending:
		return ":hourglass_flowing_sand:"
	case jit.StatusApproved:
		return ":white_check_mark:"
	case jit.StatusScheduled:
		return ":calendar:"
	case jit.StatusDeclined:
		return ":x:"
	case jit.StatusRevoked:
		return ":no_entry:"
	default:
		return ":black_circle_for_record:"
	}
}

// statusLine says where the request is, who decided and when.
func statusLine(r *jit.AccessRequest, counted int) string {
	by := func(types ...string) string {
		for i := len(r.Timeline) - 1; i >= 0; i-- {
			e := r.Timeline[i]
			for _, t := range types {
				if e.Type == t {
					s := "*" + esc(e.Actor) + "*"
					if e.Via == jit.ViaSlack {
						s += " via Slack"
					}
					return s
				}
			}
		}
		return ""
	}
	note := func(t string) string {
		for i := len(r.Timeline) - 1; i >= 0; i-- {
			if r.Timeline[i].Type == t && r.Timeline[i].Note != "" {
				return r.Timeline[i].Note
			}
		}
		return ""
	}
	switch r.Status {
	case jit.StatusPending:
		s := "Waiting for approval"
		if r.StartAt != nil {
			s += " for " + slackTime(*r.StartAt)
		}
		if r.ApprovalsRequired > 1 {
			s += fmt.Sprintf(" (%d of %d)", counted, r.ApprovalsRequired)
		}
		if r.LastError != "" {
			s += "\n:warning: the last approval failed: " + esc(r.LastError)
		}
		return s
	case jit.StatusScheduled:
		s := "Approved by " + by("approved") + "; starts " + slackTime(*r.StartAt) + ", until " + slackTime(*r.ExpiresAt)
		if r.LastError != "" {
			s += "\n:warning: could not start yet: " + esc(r.LastError) + " (retrying)"
		}
		return s
	case jit.StatusApproved:
		s := "Approved by " + by("approved")
		if r.ExpiresAt != nil {
			s += ", until " + slackTime(*r.ExpiresAt)
		}
		if r.Enforcement.ConfirmedAt != nil {
			s += "\nConfirmed on the device"
		} else {
			s += "\nNot yet confirmed on the device"
		}
		return s
	case jit.StatusDeclined:
		s := "Declined by " + by("declined")
		if n := note("declined"); n != "" {
			s += ": " + esc(n)
		}
		return s
	case jit.StatusCancelled:
		return "Withdrawn by the requester"
	case jit.StatusRevoked:
		s := "Ended early by " + by("revoked")
		if r.Enforcement.RemovedAt != nil {
			s += "\nAccess confirmed gone from the device"
		}
		return s + groupsStuckLine(r) + groupsKeptLine(r)
	case jit.StatusExpired:
		if !r.Granted() {
			return "Expired without a decision"
		}
		s := "Access ended"
		if r.ExpiresAt != nil {
			s += " " + slackTime(*r.ExpiresAt)
		}
		if r.Enforcement.RemovedAt != nil {
			s += "\nAccess confirmed gone from the device"
		}
		return s + groupsStuckLine(r) + groupsKeptLine(r)
	}
	return string(r.Status)
}

// groupsStuckLine warns, on an ended request, that its Okta or Google
// memberships are still in place after jitd kept failing to remove them.
func groupsStuckLine(r *jit.AccessRequest) string {
	s := ""
	for _, set := range r.GroupSets() {
		if set.Stuck() {
			s += "\n:warning: still in the " + set.Label + " group " + esc(strings.Join(set.Added(), ", ")) + "; jitd keeps trying to remove it"
		}
	}
	return s
}

// groupsKeptLine says, on an ended request, which groups the requester
// stayed in when it ended because another running request of theirs held
// them. It is a record of that moment, so it is worded in the past.
func groupsKeptLine(r *jit.AccessRequest) string {
	s := ""
	for _, set := range r.GroupSets() {
		if kept := set.Kept(); len(kept) > 0 {
			s += "\nWhen this ended, another running request still held the " + set.Label + " group " + esc(strings.Join(kept, ", ")) + ", so the membership stayed; that request removes it when it ends"
		}
	}
	return s
}

// renderGroupAlert builds the direct message to an admin about a request
// whose Okta or Google memberships jitd cannot remove. Like the request
// message it is rebuilt from the request, so it turns into the all-clear
// once the removal goes through. It speaks of every kind the admins were
// alerted about, each under its own name.
func renderGroupAlert(r *jit.AccessRequest, url string) slack.Message {
	link := fmt.Sprintf("<%s|%s>", url, esc(r.WorkflowName))
	var texts, plains []string
	sets := r.GroupSets()
	alerted := func(set jit.GroupSet) bool { return set.Grant != nil && set.Grant.AlertedAt != nil }
	some := slices.ContainsFunc(sets, alerted)
	for _, set := range sets {
		if set.Grant == nil || some && !alerted(set) {
			continue
		}
		text, plain := groupAlert(r, set, link)
		texts, plains = append(texts, text), append(plains, plain)
	}
	if len(texts) == 0 {
		// The record of the alert is gone; the request still says how it ended.
		texts = []string{fmt.Sprintf(":white_check_mark: *Group removal is no longer failing · %s*", link)}
		plains = []string{"Group removal is no longer failing for " + r.Requester.Actor()}
	}
	text, plain := strings.Join(texts, "\n\n"), strings.Join(plains, "; ")
	return slack.Message{Text: plain, Blocks: []slack.Block{
		slack.Section(slack.Mrkdwn(text)),
		slack.Context(slack.Mrkdwn("`" + r.ID + "`")),
		slack.Actions("jit_actions", slack.LinkButton(actionOpen, "Open", url)),
	}}
}

// slackTime shows t in the reader's own time zone, with a UTC fallback.
func slackTime(t time.Time) string {
	return fmt.Sprintf("<!date^%d^{date_short_pretty} {time}|%s>", t.Unix(), t.UTC().Format("2006-01-02 15:04 UTC"))
}

// esc escapes text for Slack's mrkdwn: &, < and > are its control
// characters (links, mentions). It also keeps people from pinging @here.
func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// quote renders a reason as a block quote, one "> " per line.
func quote(s string) string {
	lines := strings.Split(esc(s), "\n")
	for i, l := range lines {
		lines[i] = "> " + l
	}
	out := strings.Join(lines, "\n")
	if len(out) > 2900 { // a section's text is capped at 3000
		out = out[:2900] + "…"
	}
	return out
}

// digest is a short hash of a message, to skip updates that change nothing.
func digest(m slack.Message) string {
	b, _ := json.Marshal(m)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// groupAlert words the alert, or the all-clear, for one kind of group.
func groupAlert(r *jit.AccessRequest, set jit.GroupSet, link string) (text, plain string) {
	l, g := set.Label, set.Grant
	who, added := "`"+esc(g.Login)+"`", strings.Join(set.Added(), ", ")
	if set.Stuck() {
		plain = fmt.Sprintf("%s removal is failing: %s is still in %s", l, r.Requester.Actor(), added)
		text = fmt.Sprintf(":warning: *%s removal is failing · %s*\nThe access of %s has ended, but the %s user is still in *%s*. jitd keeps trying; take the user out in %s if this cannot wait.",
			l, link, who, l, esc(added), l)
		if e := g.Error; e != "" {
			if len(e) > 600 {
				e = e[:600] + "…"
			}
			text += "\n" + quote(e)
		}
		return text, plain
	}
	// Say only what is true: a group another running request holds was
	// not removed, and the user is still in it.
	removed, kept := strings.Join(set.Removed(), ", "), strings.Join(set.Kept(), ", ")
	later := "another running request of theirs holds it and removes it when it ends"
	switch {
	case kept == "":
		plain = fmt.Sprintf("%s removal went through: %s is out of %s", l, r.Requester.Actor(), added)
		text = fmt.Sprintf(":white_check_mark: *%s removal went through · %s*\nThe %s user %s is out of *%s*.", l, link, l, who, esc(added))
	case removed == "":
		plain = fmt.Sprintf("%s removal is no longer failing: %s stays in %s through another running request", l, r.Requester.Actor(), kept)
		text = fmt.Sprintf(":white_check_mark: *%s removal is no longer failing · %s*\nThe %s user %s is still in *%s*: %s.",
			l, link, l, who, esc(kept), later)
	default:
		plain = fmt.Sprintf("%s removal went through: %s is out of %s and stays in %s through another running request", l, r.Requester.Actor(), removed, kept)
		text = fmt.Sprintf(":white_check_mark: *%s removal went through · %s*\nThe %s user %s is out of *%s*, and still in *%s*: %s.",
			l, link, l, who, esc(removed), esc(kept), later)
	}
	return text, plain
}
