package jit

import (
	"encoding/json"
	"io"
	"os"
)

// auditLine is one access-request record, as a single JSON line. request is
// the stored AccessRequest: who asked, who approved, what was granted, and
// the timeline. It holds no Tailscale, Slack, Okta, or Google credential.
type auditLine struct {
	// Severity is what Cloud Logging reads when the line arrives on stderr.
	// Without it, that stream is recorded as an error.
	Severity string         `json:"severity"`
	Msg      string         `json:"msg"`
	Event    Event          `json:"event"`
	Request  *AccessRequest `json:"request"`
}

// AuditMessage is the msg field on every audit line, so a log sink can
// select these lines and leave jitd's other logs alone.
const AuditMessage = "jit request"

// AuditSeverity is the Cloud Logging severity of a request-change line.
const AuditSeverity = "INFO"

// WriteAuditLine writes one JSON object and a newline.
func WriteAuditLine(w io.Writer, r *AccessRequest, ev Event) error {
	if r == nil {
		return nil
	}
	b, err := json.Marshal(auditLine{Severity: AuditSeverity, Msg: AuditMessage, Event: ev, Request: r})
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// RequestLog is a Notifier that writes each saved change as one JSON line.
// A nil writer uses stderr, where jitd's other logs go. It returns at once
// and does not call back into the Service.
type RequestLog struct {
	W io.Writer
}

// RequestChanged writes the change. A write error is ignored: the access
// decision has already been saved, and this runs while the service lock is
// held.
func (l RequestLog) RequestChanged(r *AccessRequest, ev Event) {
	w := l.W
	if w == nil {
		w = os.Stderr
	}
	_ = WriteAuditLine(w, r, ev)
}
