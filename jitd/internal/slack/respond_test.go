package slack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A private reply to a click must not overwrite the message clicked on.
func TestRespondKeepsOriginal(t *testing.T) {
	var body map[string]any
	c := New("xoxb-1", "xapp-1")
	c.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	if err := c.Respond(context.Background(), "https://hooks.slack.com/actions/x", Message{Text: "no"}); err != nil {
		t.Fatal(err)
	}
	if body["replace_original"] != false || body["response_type"] != "ephemeral" {
		t.Errorf("body = %v", body)
	}
}
