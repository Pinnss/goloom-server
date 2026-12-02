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

// TestDoAuthWithCookiesMintsCreds drives the full 5-step ladder against
// a fake VK and pins three things: the request ORDER, the credentials
// each step carries (Cookie on every call, Bearer on the API calls, the
// auth_token inside anonymLogin's session_data), and the mapping of the
// join response into AuthResult.
func TestDoAuthWithCookiesMintsCreds(t *testing.T) {
	var mu sync.Mutex
	var calls []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		calls = append(calls, r.URL.Path+"|"+r.URL.RawQuery+"|"+r.Form.Get("method"))
		mu.Unlock()

		if r.URL.Query().Get("act") == "web_token" {
			if r.Header.Get("Cookie") == "" {
				t.Errorf("web_token: no Cookie header")
			}
			writeJSON(w, map[string]any{"data": map[string]any{"access_token": "wt-123"}})
			return
		}
		switch r.URL.Path {
		case "/method/calls.getSettings":
			if r.Header.Get("Authorization") != "Bearer wt-123" {
				t.Errorf("calls.getSettings: Authorization = %q, want Bearer wt-123", r.Header.Get("Authorization"))
			}
			writeJSON(w, map[string]any{"response": map[string]any{"settings": map[string]any{"public_key": "PK-1"}}})
		case "/method/messages.getCallToken":
			if r.Header.Get("Authorization") != "Bearer wt-123" {
				t.Errorf("messages.getCallToken: Authorization = %q, want Bearer wt-123", r.Header.Get("Authorization"))
			}
			writeJSON(w, map[string]any{"response": map[string]any{
				"token":        "at-456",
				"api_base_url": "http://" + r.Host + "/ok",
			}})
		case "/ok/fb.do":
			switch r.Form.Get("method") {
			case "auth.anonymLogin":
				var sd map[string]any
				if err := json.Unmarshal([]byte(r.Form.Get("session_data")), &sd); err != nil {
					t.Fatalf("session_data: %v", err)
				}
				if sd["auth_token"] != "at-456" {
					t.Errorf("session_data.auth_token = %v, want at-456", sd["auth_token"])
				}
				if r.Header.Get("Cookie") == "" {
					t.Errorf("anonymLogin: no Cookie header")
				}
				writeJSON(w, map[string]any{"session_key": "sk-789"})
			case "vchat.joinConversationByLink":
				if r.Form.Get("session_key") != "sk-789" {
					t.Errorf("join: session_key = %q, want sk-789", r.Form.Get("session_key"))
				}
				if r.Form.Get("joinLink") != "AmMgBmK" {
					t.Errorf("join: joinLink = %q, want AmMgBmK", r.Form.Get("joinLink"))
				}
				if r.Form.Get("anonymToken") != "" {
					t.Errorf("join: anonymToken = %q — the cookie path must NOT send one", r.Form.Get("anonymToken"))
				}
				if r.Header.Get("Cookie") == "" {
					t.Errorf("join: no Cookie header")
				}
				writeJSON(w, map[string]any{
					"token":     "call-token",
					"endpoint":  "wss://sfu.test/ws?userId=111&peerId=222",
					"wt_endpoint": "https://sfu.test/wt?x=1",
					"id":        "conv-1",
					"turn_server": map[string]any{
						"username":   "turn-user",
						"credential": "turn-pass",
						"urls":       []string{"turn:relay1.test:3478?a=b", "turn:relay2.test:3478"},
					},
					"stun_server": map[string]any{"urls": []string{"stun:s.test:3478"}},
				})
			default:
				t.Errorf("unexpected okcdn method %q", r.Form.Get("method"))
				w.WriteHeader(400)
			}
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cookieAuthLoginBase = srv.URL
	cookieAuthAPIBase = srv.URL
	defer func() {
		cookieAuthLoginBase = "https://login.vk.ru"
		cookieAuthAPIBase = "https://api.vk.ru"
	}()

	res, err := DoAuthWithCookies(context.Background(), log.New(io.Discard, "", 0), CookieAuthSpec{
		ShortID:      "AmMgBmK",
		CookieHeader: "remixsid=RS; p=PP",
		DeviceID:     "dev-1",
	})
	if err != nil {
		t.Fatalf("DoAuthWithCookies: %v", err)
	}
	if res.TurnUser != "turn-user" || res.TurnPass != "turn-pass" {
		t.Errorf("creds = %s/%s, want turn-user/turn-pass", res.TurnUser, res.TurnPass)
	}
	if len(res.TurnURLs) != 2 || res.TurnURLs[0] != "turn:relay1.test:3478?a=b" {
		t.Errorf("TurnURLs = %v", res.TurnURLs)
	}
	if res.PeerID != "222" || res.CallID != "conv-1" {
		t.Errorf("peer=%s call=%s", res.PeerID, res.CallID)
	}

	// Order: web_token → getSettings → getCallToken → anonymLogin → join.
	mu.Lock()
	defer mu.Unlock()
	wantOrder := []string{"web_token", "calls.getSettings", "messages.getCallToken", "auth.anonymLogin", "vchat.joinConversationByLink"}
	if len(calls) != len(wantOrder) {
		t.Fatalf("saw %d calls, want %d: %v", len(calls), len(wantOrder), calls)
	}
	for i, c := range calls {
		var name string
		switch {
		case strings.Contains(c, "act=web_token"):
			name = "web_token"
		case strings.Contains(c, "/method/calls.getSettings"):
			name = "calls.getSettings"
		case strings.Contains(c, "/method/messages.getCallToken"):
			name = "messages.getCallToken"
		case strings.Contains(c, "auth.anonymLogin"):
			name = "auth.anonymLogin"
		case strings.Contains(c, "vchat.joinConversationByLink"):
			name = "vchat.joinConversationByLink"
		}
		if name != wantOrder[i] {
			t.Errorf("call %d = %s, want %s (all: %v)", i, name, wantOrder[i], calls)
		}
	}
}

// TestDoAuthWithCookiesRejectsDeadCookie: web_token answering with an
// empty token must surface as ErrVKCookieRejected, not as a retryable
// network error.
func TestDoAuthWithCookiesRejectsDeadCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"data": map[string]any{}})
	}))
	defer srv.Close()
	cookieAuthLoginBase = srv.URL
	cookieAuthAPIBase = srv.URL
	defer func() {
		cookieAuthLoginBase = "https://login.vk.ru"
		cookieAuthAPIBase = "https://api.vk.ru"
	}()

	_, err := DoAuthWithCookies(context.Background(), log.New(io.Discard, "", 0), CookieAuthSpec{
		ShortID:      "AmMgBmK",
		CookieHeader: "remixsid=dead",
		DeviceID:     "dev-1",
	})
	if !errors.Is(err, ErrVKCookieRejected) {
		t.Fatalf("err = %v, want ErrVKCookieRejected", err)
	}
}

// TestDoAuthWithCookiesRequiresCookie: an empty header is rejected
// before any network activity.
func TestDoAuthWithCookiesRequiresCookie(t *testing.T) {
	_, err := DoAuthWithCookies(context.Background(), log.New(io.Discard, "", 0), CookieAuthSpec{
		ShortID: "AmMgBmK",
	})
	if !errors.Is(err, ErrVKCookieRejected) {
		t.Fatalf("err = %v, want ErrVKCookieRejected", err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
