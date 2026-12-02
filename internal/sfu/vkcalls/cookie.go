// VK Calls logged-in (cookie) auth chain вЂ” the non-anonymous way to
// mint TURN credentials for a call link.
//
// VK's anonymous ladder (auth.go) stops being available whenever VK
// turns off anonymous call join вЂ” the 2026-06-24 outage rejected every
// freshly-minted anon token with error.webrtc.auth.anonym_token.not_found,
// and 2026-12-02 closed anonymous login again. The fallback that keeps
// working both times is a LOGGED-IN VK web session: the user signs in to
// a (burner) account in a WebView, the app harvests the `remixsid` and
// `p` cookies (VKAuthWebView on iOS / VKLoginDialog on Android), and the
// mint below runs as that authenticated user instead of anonymously.
// No captcha, because the login already passed one.
//
// Recipe ported from anton48/vk-turn-proxy-ios pkg/proxy/creds_vkcookie.go
// (which cites ildarmaga/pwdtt-client commit 550a6cc):
//
//	remixsid в†’ login.vk.ru/?act=web_token            в†’ web access_token
//	         в†’ api.vk.ru/method/calls.getSettings      в†’ OK.ru public_key
//	         в†’ api.vk.ru/method/messages.getCallToken  в†’ authed call token + okcdn base
//	         в†’ okcdn auth.anonymLogin (session_data carries auth_token) в†’ session_key
//	         в†’ okcdn vchat.joinConversationByLink (session_key, NO anonymToken) в†’ turn_server
//
// The endpoint constants are the same as the anonymous path's: the web
// app_id is VK_WEB's own, the API version rides the repo-wide value so
// both ladders track VK's changes together.

package vkcalls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Pinnss/goloom-server/pkg/vkauth"
)

// ErrVKCookieRejected signals that VK no longer accepts the logged-in
// cookie (expired, invalidated, or incomplete) вЂ” the user must sign in
// again. It is deliberately distinct from a transient network error so
// the app can stop the connect with a clear "re-login" message instead
// of retrying a dead session.
var ErrVKCookieRejected = errors.New("vk cookie rejected: expired/invalid/incomplete (re-login required)")

// cookieAuthLoginBase / cookieAuthAPIBase are the endpoints the
// cookie-auth ladder dials. Vars so tests can point both at a fake
// server; production always uses vk.ru вЂ” VK's current home after the
// vk.comв†’vk.ru migration.
var cookieAuthLoginBase = "https://login.vk.ru"
var cookieAuthAPIBase = "https://api.vk.ru"

// CookieAuthSpec is the input bundle for [DoAuthWithCookies].
type CookieAuthSpec struct {
	ShortID string // "AmMgBmKMd6Wei0nBvp0uQC7IGgltlMzwNvmOKKb9hGU"

	// CookieHeader is the harvested logged-in session, ready to send:
	// "remixsid=вЂ¦; p=вЂ¦". The two cookies live on different domains
	// (.vk.ru / .login.vk.ru) and both must be present вЂ” a session
	// cookie alone gets web_token to answer with an empty token.
	CookieHeader string

	DeviceID string // uuid, fresh per mint
}

// DoAuthWithCookies mints TURN credentials for the call link using a
// logged-in VK session instead of the anonymous ladder. Returns the
// same [AuthResult] shape as [DoAuth]; only the fields the SRTP client
// path consumes (TurnURLs/TurnUser/TurnPass, PeerID for the log) are
// guaranteed to be populated meaningfully.
//
// Errors are shaped like DoAuth's: each step wraps its own name, and a
// dead cookie surfaces as [ErrVKCookieRejected] from step 1 so callers
// can classify it.
func DoAuthWithCookies(ctx context.Context, lg *log.Logger, spec CookieAuthSpec) (*AuthResult, error) {
	spec.CookieHeader = strings.TrimSpace(spec.CookieHeader)
	if spec.CookieHeader == "" {
		return nil, fmt.Errorf("%w: empty cookie header", ErrVKCookieRejected)
	}
	if spec.ShortID == "" {
		return nil, fmt.Errorf("empty call short id")
	}

	client := &http.Client{Timeout: 30 * time.Second}
	// One browser profile for the whole ladder вЂ” same rule as the
	// anonymous path: switching fingerprints mid-flow is a bot signal.
	profile := vkauth.PickProfile()
	res := &AuthResult{Profile: profile}
	lg.Printf("auth identity (cookie): %s", shortUA(profile.UserAgent))

	// Step 1: web_token вЂ” exchange the session cookie for a web access
	// token. This is where a dead cookie shows itself: VK answers 200
	// with an empty access_token, which must read as "re-login", not as
	// a network failure to retry.
	vkToken, err := cookieWebToken(ctx, client, lg, profile, spec.CookieHeader)
	if err != nil {
		return nil, fmt.Errorf("web_token: %w", err)
	}
	lg.Printf("step 1 вњ“ web token: %sвЂ¦", vkToken[:min(len(vkToken), 16)])
	vkDelayRandom(ctx, 100, 150)

	// Step 2: calls.getSettings вЂ” the OK.ru application public_key the
	// okcdn calls below authenticate with.
	appKey, err := cookieCallsGetSettings(ctx, client, lg, profile, spec.CookieHeader, vkToken)
	if err != nil {
		return nil, fmt.Errorf("calls.getSettings: %w", err)
	}
	lg.Printf("step 2 вњ“ ok application key: %sвЂ¦", appKey[:min(len(appKey), 8)])
	vkDelayRandom(ctx, 100, 200)

	// Step 3: messages.getCallToken вЂ” authed call token + the okcdn
	// base URL this session is served from.
	authToken, apiBase, err := cookieGetCallToken(ctx, client, lg, profile, spec.CookieHeader, vkToken)
	if err != nil {
		return nil, fmt.Errorf("messages.getCallToken: %w", err)
	}
	lg.Printf("step 3 вњ“ call token: %sвЂ¦, api base %s", authToken[:min(len(authToken), 16)], apiBase)
	vkDelayRandom(ctx, 100, 200)

	// Step 4: auth.anonymLogin вЂ” the name is VK's own; with a logged-in
	// session the difference from the anonymous ladder is that
	// session_data carries auth_token instead of being anonymous.
	sessionData, err := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      spec.DeviceID,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	})
	if err != nil {
		return nil, fmt.Errorf("session_data marshal: %w", err)
	}
	form := url.Values{}
	form.Set("method", "auth.anonymLogin")
	form.Set("application_key", appKey)
	form.Set("format", "JSON")
	form.Set("session_data", string(sessionData))
	body, err := postForm(ctx, client, apiBase, form, profile, map[string]string{
		"Cookie": spec.CookieHeader,
	})
	if err != nil {
		return nil, fmt.Errorf("anonymLogin: %w", err)
	}
	var loginResp struct {
		SessionKey string `json:"session_key"`
		ErrorCode  int    `json:"error_code,omitempty"`
		ErrorMsg   string `json:"error_msg,omitempty"`
	}
	if err := json.Unmarshal(body, &loginResp); err != nil {
		return nil, fmt.Errorf("anonymLogin: json: %w (body=%s)", err, snippet(body))
	}
	if loginResp.ErrorCode != 0 {
		return nil, fmt.Errorf("anonymLogin: ok error %d: %s", loginResp.ErrorCode, loginResp.ErrorMsg)
	}
	if loginResp.SessionKey == "" {
		return nil, fmt.Errorf("anonymLogin: missing session_key: %s", snippet(body))
	}
	res.SessionKey = loginResp.SessionKey
	lg.Printf("step 4 вњ“ session_key: %sвЂ¦", loginResp.SessionKey[:min(len(loginResp.SessionKey), 16)])
	vkDelayRandom(ctx, 100, 200)

	// Step 5: join вЂ” TURN creds via session_key, NO anonymToken. This
	// is the request the anonymous closure rejects; with a logged-in
	// session it answers with the same turn_server payload as always.
	joinForm := url.Values{}
	joinForm.Set("joinLink", spec.ShortID)
	joinForm.Set("isVideo", "false")
	joinForm.Set("isAudio", "false")
	joinForm.Set("protocolVersion", "5")
	joinForm.Set("capabilities", "2F7F")
	joinForm.Set("method", "vchat.joinConversationByLink")
	joinForm.Set("format", "JSON")
	joinForm.Set("application_key", appKey)
	joinForm.Set("session_key", loginResp.SessionKey)
	body, err = postForm(ctx, client, apiBase, joinForm, profile, map[string]string{
		"Cookie": spec.CookieHeader,
	})
	if err != nil {
		return nil, fmt.Errorf("joinConversationByLink: %w", err)
	}
	var join okJoinResponse
	if err := json.Unmarshal(body, &join); err != nil {
		return nil, fmt.Errorf("joinConversationByLink: json: %w (body=%s)", err, snippet(body))
	}
	if join.ErrorCode != 0 {
		return nil, fmt.Errorf("joinConversationByLink: ok error %d: %s", join.ErrorCode, join.ErrorMsg)
	}
	res.WSEndpoint = join.Endpoint
	res.WTEndpoint = join.WTEndpoint
	res.CallToken = join.Token
	res.CallID = join.ID
	res.TurnURLs = join.TurnServer.URLs
	res.TurnUser = join.TurnServer.Username
	res.TurnPass = join.TurnServer.Credential
	res.StunURLs = join.StunServer.URLs
	res.P2PForbidden = join.P2PForbidden
	if u, err := url.Parse(join.Endpoint); err == nil {
		q := u.Query()
		res.UserID = q.Get("userId")
		res.PeerID = q.Get("peerId")
	}
	lg.Printf("step 5 вњ“ call %s peer=%s turn relays=%d", res.CallID, res.PeerID, len(res.TurnURLs))
	return res, nil
}

// в”Ђв”Ђв”Ђ steps в”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђв”Ђ

// cookieWebToken posts login.vk.ru/?act=web_token carrying the session
// cookie and returns data.access_token. An empty token wraps
// [ErrVKCookieRejected]: the cookie is no longer a valid session.
func cookieWebToken(ctx context.Context, c *http.Client, lg *log.Logger, profile vkauth.BrowserProfile, cookieHeader string) (string, error) {
	form := url.Values{}
	form.Set("version", "1")
	form.Set("app_id", vkClientID)
	body, err := postForm(ctx, c, cookieAuthLoginBase+"/?act=web_token", form, profile, map[string]string{
		"Cookie": cookieHeader,
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		Data struct {
			AccessToken string `json:"access_token"`
			Token       string `json:"token"`
		} `json:"data"`
		Error *vkAPIError `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("json: %w (body=%s)", err, snippet(body))
	}
	if resp.Error != nil {
		return "", fmt.Errorf("%w: %s", ErrVKCookieRejected, resp.Error.describe())
	}
	tok := resp.Data.AccessToken
	if tok == "" {
		tok = resp.Data.Token
	}
	if tok == "" {
		return "", fmt.Errorf("%w: web_token answered with no access_token (resp=%s)", ErrVKCookieRejected, snippet(body))
	}
	return tok, nil
}

// cookieCallsGetSettings returns the OK.ru application public_key for
// this session, falling back to the hardcoded default VK ships.
func cookieCallsGetSettings(ctx context.Context, c *http.Client, lg *log.Logger, profile vkauth.BrowserProfile, cookieHeader, bearer string) (string, error) {
	form := url.Values{}
	form.Set("v", vkAPIVersion)
	body, err := postForm(ctx, c, cookieAuthAPIBase+"/method/calls.getSettings", form, profile, map[string]string{
		"Cookie":        cookieHeader,
		"Authorization": "Bearer " + bearer,
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		Response struct {
			Settings struct {
				PublicKey string `json:"public_key"`
			} `json:"settings"`
			PublicKey string `json:"public_key"`
		} `json:"response"`
		Error *vkAPIError `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("json: %w (body=%s)", err, snippet(body))
	}
	if resp.Error != nil {
		return "", fmt.Errorf("api error: %s", resp.Error.describe())
	}
	if k := resp.Response.Settings.PublicKey; k != "" {
		return k, nil
	}
	if k := resp.Response.PublicKey; k != "" {
		return k, nil
	}
	return okApplicationKey, nil
}

// cookieGetCallToken returns messages.getCallToken's auth token and the
// okcdn base URL (normalised to its /fb.do endpoint).
func cookieGetCallToken(ctx context.Context, c *http.Client, lg *log.Logger, profile vkauth.BrowserProfile, cookieHeader, bearer string) (string, string, error) {
	form := url.Values{}
	form.Set("v", vkAPIVersion)
	form.Set("env", "production")
	body, err := postForm(ctx, c, cookieAuthAPIBase+"/method/messages.getCallToken", form, profile, map[string]string{
		"Cookie":        cookieHeader,
		"Authorization": "Bearer " + bearer,
	})
	if err != nil {
		return "", "", err
	}
	var resp struct {
		Response struct {
			Token      string `json:"token"`
			APIBaseURL string `json:"api_base_url"`
		} `json:"response"`
		Error *vkAPIError `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", fmt.Errorf("json: %w (body=%s)", err, snippet(body))
	}
	if resp.Error != nil {
		return "", "", fmt.Errorf("api error: %s", resp.Error.describe())
	}
	if resp.Response.Token == "" {
		return "", "", fmt.Errorf("no token (resp=%s)", snippet(body))
	}
	if resp.Response.APIBaseURL == "" {
		return "", "", fmt.Errorf("no api_base_url")
	}
	base := strings.TrimRight(resp.Response.APIBaseURL, "/")
	if !strings.HasSuffix(base, "/fb.do") {
		base += "/fb.do"
	}
	return resp.Response.Token, base, nil
}

// vkAPIError is VK's standard error envelope ({"error":{"error_code":N,
// "error_msg":"вЂ¦"}}). Pointer so a present-but-empty error object is
// still distinguishable from no error at all.
type vkAPIError struct {
	ErrorCode int    `json:"error_code"`
	ErrorMsg  string `json:"error_msg"`
}

func (e *vkAPIError) describe() string {
	return fmt.Sprintf("error_code=%d %s", e.ErrorCode, e.ErrorMsg)
}
