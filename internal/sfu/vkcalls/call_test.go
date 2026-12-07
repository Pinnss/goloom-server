package vkcalls

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCreateCallMintsLink drives calls.start against a fake VK and pins
// the query parameters (v + access_token) and the join_link mapping.
func TestCreateCallMintsLink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/method/calls.start" {
			t.Errorf("path = %q, want /method/calls.start", r.URL.Path)
		}
		if q.Get("access_token") != "tok-1" {
			t.Errorf("access_token = %q, want tok-1", q.Get("access_token"))
		}
		if q.Get("v") == "" {
			t.Errorf("v is empty — must carry the API version")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"response":{"join_link":"https://vk.com/call/join/AbCdEf"}}`))
	}))
	defer srv.Close()
	callsStartHosts = []string{srv.URL}
	defer func() { callsStartHosts = []string{"https://api.vk.ru", "https://api.vk.com"} }()

	link, err := CreateCall(context.Background(), log.New(io.Discard, "", 0), "tok-1")
	if err != nil {
		t.Fatalf("CreateCall: %v", err)
	}
	if link != "https://vk.com/call/join/AbCdEf" {
		t.Fatalf("link = %q", link)
	}
}

// TestCreateCallSurfacesVKError: a VK-level refusal is reported as a VK
// error and stops the host walk.
func TestCreateCallSurfacesVKError(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":{"error_code":5,"error_msg":"User authorization failed: invalid access_token"}}`))
	}))
	defer srv.Close()
	callsStartHosts = []string{srv.URL, srv.URL}
	defer func() { callsStartHosts = []string{"https://api.vk.ru", "https://api.vk.com"} }()

	_, err := CreateCall(context.Background(), log.New(io.Discard, "", 0), "dead-token")
	if err == nil {
		t.Fatal("want error, got nil")
	}
	var vkErr *callsStartVKError
	if !errors.As(err, &vkErr) {
		t.Fatalf("err = %v, want *callsStartVKError", err)
	}
	if calls != 1 {
		t.Fatalf("hosts tried = %d, want 1 (a VK answer stops the walk)", calls)
	}
}

// TestCreateCallRequiresToken: an empty token is rejected before any
// network activity.
func TestCreateCallRequiresToken(t *testing.T) {
	if _, err := CreateCall(context.Background(), log.New(io.Discard, "", 0), "  "); err == nil {
		t.Fatal("want error, got nil")
	}
}
