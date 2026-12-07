package vkcalls

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestIsWorkspaceLink pins the host-based kind detection: a WorkSpace link
// is one by its HOST alone, and only /join/<code> paths yield a code.
func TestIsWorkspaceLink(t *testing.T) {
	cases := []struct {
		link string
		code string
		ok   bool
	}{
		{"https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ", "AbCdEf-0123_xyzXYZ", true},
		{"calls.myteam.mail.ru/join/AbCdEf", "AbCdEf", true},
		{"HTTPS://CALLS.MyTeam.Mail.RU/join/AbCdEf", "AbCdEf", true},
		{"https://calls.myteam.mail.ru/join/AbCdEf?x=1", "", false},
		{"https://calls.myteam.mail.ru/call/join/AbCdEf", "", false},
		{"https://vk.com/call/join/AbCdEf", "", false},
		{"https://user@calls.myteam.mail.ru/join/AbCdEf", "", false},
		{"https://calls.myteam.mail.ru/join/a b", "", false},
	}
	for _, c := range cases {
		code, ok := IsWorkspaceLink(c.link)
		if ok != c.ok || code != c.code {
			t.Errorf("IsWorkspaceLink(%q) = %q,%v; want %q,%v", c.link, code, ok, c.code, c.ok)
		}
	}
}

// TestWorkspaceAuthMintsCreds drives the 5-step guest join against a fake
// WorkSpace and pins the request order, the headers, the form fields and
// the result mapping.
func TestWorkspaceAuthMintsCreds(t *testing.T) {
	var mu sync.Mutex
	var calls []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		calls = append(calls, r.URL.Path+"|"+r.Form.Get("method"))
		mu.Unlock()
		if r.Header.Get("Origin") != "https://myteam.mail.ru" || r.Header.Get("Referer") != "https://myteam.mail.ru/" {
			t.Errorf("Origin/Referer missing on %s", r.URL.Path)
		}
		switch {
		case r.URL.Path == "/api/v150/rapi/auth/guest":
			writeJSONMap(w, map[string]any{
				"status": map[string]any{"code": 20000},
				"results": map[string]any{
					"token": "guest-token", "sn": "sn-1", "ts": 1700000123,
				},
			})
		case r.URL.Path == "/api/v150/wim/aim/startSession":
			if r.Form.Get("a") != "guest-token" {
				t.Errorf("startSession a = %q", r.Form.Get("a"))
			}
			writeJSONMap(w, map[string]any{
				"response": map[string]any{"data": map[string]any{"aimsid": "aimsid-1"}},
			})
		case r.URL.Path == "/api/v150/rapi/okcalls/getAuthToken":
			writeJSONMap(w, map[string]any{
				"status":  map[string]any{"code": 20000},
				"results": map[string]any{"token": "call-token-1", "apiServer": "https://calls.okcdn.ru"},
			})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "auth.anonymLogin":
			var sd map[string]any
			_ = json.Unmarshal([]byte(r.Form.Get("session_data")), &sd)
			if sd["auth_token"] != "call-token-1" || sd["version"].(float64) != 3 {
				t.Errorf("session_data = %v", sd)
			}
			if r.Form.Get("application_key") != workspaceOKAppKey {
				t.Errorf("application_key = %q", r.Form.Get("application_key"))
			}
			writeJSONMap(w, map[string]any{"session_key": "sk-1"})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "vchat.joinConversationByLink":
			if r.Form.Get("joinLink") != "AbCdEf-0123" {
				t.Errorf("joinLink = %q", r.Form.Get("joinLink"))
			}
			if r.Form.Get("anonymToken") != "call-token-1" {
				t.Errorf("anonymToken = %q", r.Form.Get("anonymToken"))
			}
			if r.Form.Get("protocolVersion") != "6" || r.Form.Get("capabilities") != "253F" {
				t.Errorf("protocolVersion/capabilities = %q/%q", r.Form.Get("protocolVersion"), r.Form.Get("capabilities"))
			}
			writeJSONMap(w, map[string]any{
				"id": "conv-1",
				"turn_server": map[string]any{
					"username":   "ws-user",
					"credential": "ws-pass",
					"urls":       []string{"turn:relay1.test:3478", "turn:relay2.test:3478"},
				},
			})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "vchat.hangupConversation":
			writeJSONMap(w, map[string]any{})
		default:
			t.Errorf("unexpected request %s method=%s", r.URL.Path, r.Form.Get("method"))
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	workspaceAPIBase = srv.URL + "/api/v150/"
	workspaceOKEndpoint = srv.URL + "/fb.do"
	defer func() {
		workspaceAPIBase = "https://u.myteam.vmailru.net/api/v150/"
		workspaceOKEndpoint = "https://calls.okcdn.ru/fb.do"
	}()

	res, err := WorkspaceAuth(context.Background(), log.New(io.Discard, "", 0), WorkspaceAuthSpec{
		Code: "AbCdEf-0123", Name: "Guest", Device: "dev-1",
	})
	if err != nil {
		t.Fatalf("WorkspaceAuth: %v", err)
	}
	if res.TurnUser != "ws-user" || res.TurnPass != "ws-pass" {
		t.Errorf("creds = %s/%s", res.TurnUser, res.TurnPass)
	}
	if len(res.TurnURLs) != 2 || res.TurnURLs[0] != "turn:relay1.test:3478" {
		t.Errorf("TurnURLs = %v", res.TurnURLs)
	}

	wantOrder := []string{
		"/api/v150/rapi/auth/guest|",
		"/api/v150/wim/aim/startSession|",
		"/api/v150/rapi/okcalls/getAuthToken|",
		"/fb.do|auth.anonymLogin",
		"/fb.do|vchat.joinConversationByLink",
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != len(wantOrder) {
		t.Fatalf("saw %d calls, want %d: %v", len(calls), len(wantOrder), calls)
	}
	for i, c := range calls {
		if c != wantOrder[i] {
			t.Errorf("call %d = %s, want %s (all: %v)", i, c, wantOrder[i], calls)
		}
	}
}

// TestCreateWorkspaceCallPinsStartConversation drives the creation and pins
// vchat.startConversation's fields plus the link normalisation.
func TestCreateWorkspaceCallPinsStartConversation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case strings.Contains(r.URL.Path, "rapi/auth/guest"):
			writeJSONMap(w, map[string]any{
				"status": map[string]any{"code": 20000},
				"results": map[string]any{
					"token": "guest-token", "sn": "sn-1", "ts": 1700000123,
				},
			})
		case strings.Contains(r.URL.Path, "wim/aim/startSession"):
			writeJSONMap(w, map[string]any{
				"response": map[string]any{"data": map[string]any{"aimsid": "aimsid-1"}},
			})
		case strings.Contains(r.URL.Path, "rapi/okcalls/getAuthToken"):
			writeJSONMap(w, map[string]any{
				"status":  map[string]any{"code": 20000},
				"results": map[string]any{"token": "call-token-1", "apiServer": "https://calls.okcdn.ru"},
			})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "auth.anonymLogin":
			writeJSONMap(w, map[string]any{"session_key": "sk-1"})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "vchat.startConversation":
			if r.Form.Get("createJoinLink") != "true" {
				t.Errorf("createJoinLink = %q", r.Form.Get("createJoinLink"))
			}
			if r.Form.Get("conversationId") == "" {
				t.Errorf("conversationId is empty")
			}
			if r.Form.Get("protocolVersion") != "6" {
				t.Errorf("protocolVersion = %q", r.Form.Get("protocolVersion"))
			}
			writeJSONMap(w, map[string]any{"id": "conv-1", "join_link": "AbCdEf-0123_xyzXYZ"})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "vchat.hangupConversation":
			writeJSONMap(w, map[string]any{})
		default:
			t.Errorf("unexpected request %s method=%s", r.URL.Path, r.Form.Get("method"))
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	workspaceAPIBase = srv.URL + "/api/v150/"
	workspaceOKEndpoint = srv.URL + "/fb.do"
	defer func() {
		workspaceAPIBase = "https://u.myteam.vmailru.net/api/v150/"
		workspaceOKEndpoint = "https://calls.okcdn.ru/fb.do"
	}()

	link, err := CreateWorkspaceCall(context.Background(), log.New(io.Discard, "", 0), "Guest")
	if err != nil {
		t.Fatalf("CreateWorkspaceCall: %v", err)
	}
	if link != "https://calls.myteam.mail.ru/join/AbCdEf-0123_xyzXYZ" {
		t.Fatalf("link = %q", link)
	}
}

// TestWorkspaceCaptchaIsTyped: an okcdn captcha answer surfaces as
// ErrWorkspaceCaptcha.
func TestWorkspaceCaptchaIsTyped(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case strings.Contains(r.URL.Path, "rapi/auth/guest"):
			writeJSONMap(w, map[string]any{
				"status": map[string]any{"code": 20000},
				"results": map[string]any{
					"token": "guest-token", "sn": "sn-1", "ts": 1700000123,
				},
			})
		case strings.Contains(r.URL.Path, "wim/aim/startSession"):
			writeJSONMap(w, map[string]any{
				"response": map[string]any{"data": map[string]any{"aimsid": "aimsid-1"}},
			})
		case strings.Contains(r.URL.Path, "rapi/okcalls/getAuthToken"):
			writeJSONMap(w, map[string]any{
				"status":  map[string]any{"code": 20000},
				"results": map[string]any{"token": "call-token-1", "apiServer": "https://calls.okcdn.ru"},
			})
		case r.URL.Path == "/fb.do" && r.Form.Get("method") == "auth.anonymLogin":
			writeJSONMap(w, map[string]any{"error_code": 14, "error_msg": "captcha needed"})
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	workspaceAPIBase = srv.URL + "/api/v150/"
	workspaceOKEndpoint = srv.URL + "/fb.do"
	defer func() {
		workspaceAPIBase = "https://u.myteam.vmailru.net/api/v150/"
		workspaceOKEndpoint = "https://calls.okcdn.ru/fb.do"
	}()

	_, err := WorkspaceAuth(context.Background(), log.New(io.Discard, "", 0), WorkspaceAuthSpec{
		Code: "AbCdEf", Name: "Guest",
	})
	if !errors.Is(err, ErrWorkspaceCaptcha) {
		t.Fatalf("err = %v, want ErrWorkspaceCaptcha", err)
	}
}

func writeJSONMap(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
