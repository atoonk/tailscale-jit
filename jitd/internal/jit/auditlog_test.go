package jit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWriteAuditLine(t *testing.T) {
	var buf bytes.Buffer
	r := &AccessRequest{
		ID: "req_1", WorkflowName: "DB", Attribute: "custom:jit_db_ro",
		Requester: Identity{Login: "alice@example.com"},
		Status:    StatusApproved,
	}
	ev := Event{Type: "approved", Actor: "bob@example.com", At: time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)}
	if err := WriteAuditLine(&buf, r, ev); err != nil {
		t.Fatal(err)
	}
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("want one line, got %q", buf.String())
	}
	var got struct {
		Severity string        `json:"severity"`
		Msg      string        `json:"msg"`
		Event    Event         `json:"event"`
		Request  AccessRequest `json:"request"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatal(err)
	}
	if got.Severity != AuditSeverity || got.Msg != AuditMessage || got.Event.Type != "approved" || got.Request.ID != "req_1" {
		t.Fatalf("line = %+v", got)
	}
	if got.Request.Requester.Login != "alice@example.com" || got.Request.WorkflowName != "DB" {
		t.Fatalf("request = %+v", got.Request)
	}
}
