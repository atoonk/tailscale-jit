package slackbot

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

// oneLineRequest is what was understood of
// "/jit request <flow> [for <duration>] [because <reason>]".
type oneLineRequest struct {
	flow     *jit.Requestable // nil if unknown or ambiguous
	duration jit.Duration     // 0 if missing or not usable
	reason   string
	problems []string // shown on the form
}

// complete is the request to file, if nothing is left to ask about it.
func (o oneLineRequest) complete() (jit.NewRequest, bool) {
	if o.flow == nil || o.duration == 0 || o.reason == "" || len(o.problems) > 0 {
		return jit.NewRequest{}, false
	}
	return jit.NewRequest{WorkflowID: o.flow.WorkflowID, Duration: o.duration, Reason: o.reason}, true
}

var becauseWord = regexp.MustCompile(`(?i)(^|\s)because(\s|$)`)

// parseRequestLine reads line against the flows the caller may request.
// Flow names can hold any words, "for" included, so the names decide where
// the flow ends and the duration starts.
func parseRequestLine(line string, flows []jit.Requestable) oneLineRequest {
	var o oneLineRequest
	head := line
	if at := becauseWord.FindStringIndex(line); at != nil {
		head, o.reason = line[:at[0]], strings.TrimSpace(line[at[1]:])
	}
	if r := []rune(o.reason); len(r) > jit.MaxNoteLen {
		o.reason = string(r[:jit.MaxNoteLen])
		o.problems = append(o.problems, "The reason was too long and has been cut.")
	}
	words := strings.Fields(head)
	name, dur := strings.Join(words, " "), ""
	flow, matches := matchFlow(name, flows)
	for i := len(words) - 1; i >= 0; i-- {
		if !strings.EqualFold(words[i], "for") {
			continue
		}
		prefix, tail := strings.Join(words[:i], " "), strings.Join(words[i+1:], " ")
		f, m := matchFlow(prefix, flows)
		_, err := jit.ParseDuration(tail)
		switch {
		case f != nil && flow != nil && err == nil:
			// Both "<prefix> for <duration>" and a flow of that whole name.
			flow, matches = nil, []string{f.WorkflowName + " (for " + tail + ")", flow.WorkflowName}
		case flow == nil && (f != nil || len(m) > 0 || prefix == "" || startsWithDigit(tail)):
			name, flow, matches, dur = prefix, f, m, tail
		}
		break
	}
	o.flow = flow
	switch {
	case flow != nil:
	case len(matches) > 0:
		o.problems = append(o.problems, fmt.Sprintf("Which flow? It could be: %s.", strings.Join(matches, "; ")))
	case name != "":
		o.problems = append(o.problems, fmt.Sprintf("No flow you can request matches %q.", name))
	default:
		o.problems = append(o.problems, "Pick a flow.")
	}
	if dur == "" {
		o.problems = append(o.problems, "Say for how long, or leave it empty for the flow's default.")
	} else if v, err := jit.ParseDuration(dur); err != nil || v < time.Minute {
		o.problems = append(o.problems, fmt.Sprintf("%q isn't a duration: use e.g. 30m or 2h.", dur))
	} else if flow != nil && jit.Duration(v) > flow.MaxDuration {
		o.problems = append(o.problems, "This flow allows up to "+flow.MaxDuration.Human()+".")
	} else {
		o.duration = jit.Duration(v)
	}
	if o.reason == "" {
		o.problems = append(o.problems, "Add a reason.")
	}
	return o
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// matchFlow finds name among flows, ignoring case: by exact name, else as a
// part of exactly one. With no single match, names lists the candidates.
func matchFlow(name string, flows []jit.Requestable) (match *jit.Requestable, names []string) {
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
	if name = norm(name); name == "" {
		return nil, nil
	}
	for _, exact := range []bool{true, false} {
		var found []*jit.Requestable
		for i := range flows {
			if n := norm(flows[i].WorkflowName); n == name || (!exact && strings.Contains(n, name)) {
				found = append(found, &flows[i])
			}
		}
		if len(found) == 1 {
			return found[0], nil
		}
		if len(found) > 1 {
			for _, f := range found {
				names = append(names, f.WorkflowName)
			}
			return nil, names
		}
	}
	return nil, nil
}
