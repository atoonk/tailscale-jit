package main

import (
	"slices"
	"testing"
)

func TestHostList(t *testing.T) {
	got := hostList(" jit.shopmonkey.internal, ,x.example ", "svc:jit", "jit.tailnet.ts.net")
	want := []string{"jit.shopmonkey.internal", "x.example", "jit", "jit.tailnet.ts.net"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := hostList("", "", ""); len(got) != 0 {
		t.Fatalf("no service: got %v, want none", got)
	}
}
