// VK WorkSpace (VK Teams) guest join and guest call creation — the
// anonymous path that survives VK's 2026-12-02 closure of anonymous VK
// call joins.
//
// A WorkSpace call link (https://calls.myteam.mail.ru/join/<code>) is
// joined as a GUEST with no login: three requests to the WorkSpace API
// give a call token, and the two okcdn calls every mint path ends with
// turn it into TURN credentials — the same kind, on the same relays,
// with VK's own quota of about ten allocations per (identity, relay).
// Each mint is a fresh identity, so the SRTP pool runs its usual model
// unchanged.
//
//	1. rapi/auth/guest          {name, scopes: ["calls/<code>"]}  → guest token, sn, ts
//	2. wim/aim/startSession     the guest token as `a`            → aimsid
//	3. rapi/okcalls/getAuthToken {aimsid}                         → call token, apiServer
//	4. okcdn auth.anonymLogin   session_data{auth_token, …}       → session_key
//	5. okcdn vchat.joinConversationByLink                         → turn_server
//	6. okcdn vchat.hangupConversation  (the join's conversation)  → out of the call
//
// A guest may also CREATE a call: vchat.startConversation with a
// conversation id the client makes up and createJoinLink=true answers
// with the new call's join code. The call outlives its creator's leave.
//
// Ported from anton48/vk-turn-proxy-ios pkg/proxy/creds_workspace*.go
// (2026-12-06, builds 504-507), with the same constants the WorkSpace
// web client sends. The HTTP layer is the package's plain browser-style
// client (postForm-style headers), not their JA3-spoofed one — same
// trade-off as the cookie path.

package vkcalls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Pinnss/goloom-server/pkg/vkauth"
)

const (
	// workspaceCallsHost is the host of a WorkSpace call link — what makes a
	// link this kind.
	workspaceCallsHost = "calls.myteam.mail.ru"
	// workspaceOKAPIServer is the only call API server this front goes on to:
	// an answer may name one, and a token of ours is never sent to a host an
	// answer chose.
	workspaceOKAPIServer = "https://calls.okcdn.ru"
	// What the web client sends with every request.
	workspaceOrigin  = "https://myteam.mail.ru"
	workspaceReferer = "https://myteam.mail.ru/"
	// workspaceStatusOK is the WorkSpace API's "done" status code.
	workspaceStatusOK = 20000
	// okcdnCaptchaNeeded is okcdn's (VK's) "captcha needed" error code.
	okcdnCaptchaNeeded = 14
	// workspaceOKAppKey is the application_key the WorkSpace client names at
	// okcdn (distinct from VK's own).
	workspaceOKAppKey = "CIAPPDKGDIHBABABA"
	// workspaceWimDevKey is the `k` field of wim/aim/startSession.
	workspaceWimDevKey = "ic1zmlWFTdkiTnkL"
	// workspaceAssertCaps and workspaceEvents are startSession's capability
	// word and event list, as the web client sends them.
	workspaceAssertCaps = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000,0946135b4c7f11d18222444553540000,0946135E4C7F11D18222444553540000"
	workspaceEvents     = "myInfo,presence,buddylist,typing,hist,webrtcMsg"
)

// workspaceAPIBase is the WorkSpace API the web client talks to, and
// workspaceOKEndpoint its okcdn endpoint. Vars so tests can point them at
// a fake server; production holds the values above.
var (
	workspaceAPIBase    = "https://u.myteam.vmailru.net/api/v150/"
	workspaceOKEndpoint = workspaceOKAPIServer + "/fb.do"
)

// ErrWorkspaceCaptcha is what every captcha asked on the WorkSpace front IS
// (errors.Is). The captcha is NOT solved on this path: the mint fails in
// words and the caller surfaces them.
var ErrWorkspaceCaptcha = errors.New("workspace: a captcha is asked")

// IsWorkspaceLink reports whether the meeting URL is a VK WorkSpace call
// link and, if so, returns its join code. The host alone decides the kind:
// a WorkSpace link is joined as a guest and never through the VK paths,
// and back. A link with a query/fragment or no usable join code is refused
// — a profile link must be the clean canonical form.
func IsWorkspaceLink(meeting string) (code string, ok bool) {
	raw := strings.TrimSpace(meeting)
	if raw == "" {
		return "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || !strings.EqualFold(u.Hostname(), workspaceCallsHost) {
		return "", false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), "/join/")
	if !ok {
		return "", false
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	code, err = url.PathUnescape(rest)
	if err != nil {
		return "", false
	}
	code = cleanWorkspaceCode(code)
	if code == "" {
		return "", false
	}
	return code, true
}

// cleanWorkspaceCode returns code if it is a join code — letters, digits,
// '-' and '_' — and "" otherwise.
func cleanWorkspaceCode(code string) string {
	if code == "" || len(code) > 256 {
		return ""
	}
	for _, c := range code {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ""
		}
	}
	return code
}

// WorkspaceAuthSpec is the input bundle for [WorkspaceAuth].
type WorkspaceAuthSpec struct {
	Code   string // join code of the WorkSpace call
	Name   string // the guest's display name in the call
	Device string // uuid-ish device id, fresh per mint
}

// WorkspaceAuth mints TURN credentials by a guest join of the WorkSpace
// call. Returns the same [AuthResult] shape as the other mint paths; only
// TurnURLs/TurnUser/TurnPass are populated meaningfully. Nothing of a
// token reaches the log.
func WorkspaceAuth(ctx context.Context, lg *log.Logger, spec WorkspaceAuthSpec) (*AuthResult, error) {
	if spec.Code == "" {
		return nil, fmt.Errorf("workspace: the link has no join code (expected https://%s/join/<code>)", workspaceCallsHost)
	}
	if spec.Name == "" {
		spec.Name = "Guest"
	}
	lg.Printf("workspace: guest join — name: %s", spec.Name)
	g, err := workspaceGuestSession(ctx, lg, spec.Name, "calls/"+spec.Code, spec.Device)
	if err != nil {
		return nil, err
	}

	// Step 5: the join — TURN credentials.
	form5 := url.Values{
		"method":          {"vchat.joinConversationByLink"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"joinLink":        {spec.Code},
		"session_key":     {g.sessionKey},
		"anonymToken":     {g.callToken},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"capabilities":    {"253F"},
	}
	resp5, err := workspacePost(ctx, lg, workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form5.Encode()), g.ua)
	if err != nil {
		return nil, fmt.Errorf("workspace step5 (vchat.joinConversationByLink): %w", err)
	}
	if err := okcdnAnswerError(resp5, "step5 (vchat.joinConversationByLink)"); err != nil {
		return nil, err
	}

	// Step 6: leave the call — whenever the join answered with a
	// conversation: the guest is in the call either way. Fire and forget:
	// the credential is ready once the join has answered.
	if callID := workspaceStr(resp5, "id"); callID != "" {
		go workspaceHangup(callID, g.sessionKey, g.ua)
	} else {
		lg.Printf("workspace: the join answer names no conversation — the guest stays in the call")
	}

	res := &AuthResult{}
	res.TurnUser = workspaceStr(resp5, "turn_server", "username")
	res.TurnPass = workspaceStr(resp5, "turn_server", "credential")
	if res.TurnUser == "" || res.TurnPass == "" {
		return nil, fmt.Errorf("workspace step5 (vchat.joinConversationByLink): no TURN username or credential in the answer (its fields: %v)", workspaceFields(resp5))
	}
	res.TurnURLs = workspaceTURNAddresses(resp5)
	if len(res.TurnURLs) == 0 {
		return nil, errors.New("workspace step5 (vchat.joinConversationByLink): turn_server.urls empty")
	}

	lg.Printf("workspace: SUCCESS — username=%s, relays=%d", res.TurnUser, len(res.TurnURLs))
	return res, nil
}

// CreateWorkspaceCall creates a new VK WorkSpace call as a guest and
// returns its link (https://calls.myteam.mail.ru/join/<code>). No login
// and no cookie is involved. The call outlives its creator's leave.
func CreateWorkspaceCall(ctx context.Context, lg *log.Logger, name string) (string, error) {
	if name == "" {
		name = "Guest"
	}
	lg.Printf("workspace: creating a call — guest name: %s", name)

	// The scope's word after "calls/" is free at the service when a call is
	// created — a random one each time.
	g, err := workspaceGuestSession(ctx, lg, name, "calls/"+strings.ReplaceAll(uuid.New().String(), "-", "")[:12], strings.ReplaceAll(uuid.New().String(), "-", ""))
	if err != nil {
		return "", err
	}

	// Step 5: the call. Its id is ours to choose; the answer repeats it.
	convID := uuid.New().String()
	form := url.Values{
		"method":          {"vchat.startConversation"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"session_key":     {g.sessionKey},
		"anonymToken":     {g.callToken},
		"conversationId":  {convID},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	}
	resp, err := workspacePost(ctx, lg, workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), g.ua)
	if err != nil {
		// No readable answer — and the request may have been taken all the
		// same: the call made, the creating guest in it. The call's id is
		// ours, so the guest is taken out by it; a hang-up for a call that
		// was never made is answered like any other and harms nothing.
		lg.Printf("workspace: the creation's answer did not arrive — the call may exist; hanging up the conversation it named")
		go workspaceHangup(convID, g.sessionKey, g.ua)
		return "", fmt.Errorf("workspace create (vchat.startConversation): %w", err)
	}
	if err := okcdnAnswerError(resp, "create (vchat.startConversation)"); err != nil {
		return "", err
	}

	// Step 6: the creating guest leaves, in line — nobody waits for a
	// credential here.
	callID := workspaceStr(resp, "id")
	if callID == "" {
		callID = convID
	}
	workspaceHangup(callID, g.sessionKey, g.ua)

	raw := workspaceStr(resp, "join_link")
	if raw == "" {
		return "", fmt.Errorf("workspace create (vchat.startConversation): no join link in the answer (its fields: %v)", workspaceFields(resp))
	}
	link, err := workspaceLinkOf(raw)
	if err != nil {
		return "", fmt.Errorf("workspace create (vchat.startConversation): %w", err)
	}
	lg.Printf("workspace: call created — a join code of %d characters", len(link))
	return link, nil
}

// workspaceLinkOf turns the creation answer's join link — a bare join code,
// or a whole link — into the canonical call link.
func workspaceLinkOf(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	bare := !strings.Contains(s, "://")
	candidate := s
	if bare {
		candidate = "https://" + workspaceCallsHost + "/join/" + s
	}
	code, ok := IsWorkspaceLink(candidate)
	if !ok || (bare && code != s) {
		return "", fmt.Errorf("the answer's join link is not one this client reads as a WorkSpace call link (%d characters)", len(s))
	}
	return "https://" + workspaceCallsHost + "/join/" + code, nil
}

// workspaceGuest is a guest's session at both services — what steps 1–4 give
// and every later request of that guest is made with.
type workspaceGuest struct {
	callToken  string
	sessionKey string
	ua         string
}

// workspaceGuestSession makes steps 1–4. The ONE place those four requests
// are made — the mint and the call's creation both start here.
func workspaceGuestSession(ctx context.Context, lg *log.Logger, name, scope, deviceID string) (*workspaceGuest, error) {
	ua := vkauth.PickProfile().UserAgent
	// The web client's device ids carry no dashes — match it.
	deviceID = strings.ReplaceAll(deviceID, "-", "")
	if deviceID == "" {
		deviceID = strings.ReplaceAll(uuid.New().String(), "-", "")
	}

	// Step 1: a guest, with the scope its caller names.
	body1, err := json.Marshal(map[string]any{
		"reqId":  uuid.New().String(),
		"params": map[string]any{"name": name, "scopes": []string{scope}},
	})
	if err != nil {
		return nil, fmt.Errorf("workspace step1 (auth/guest): %w", err)
	}
	resp1, err := workspacePost(ctx, lg, workspaceAPIBase+"rapi/auth/guest", "application/json", body1, ua)
	if err != nil {
		return nil, fmt.Errorf("workspace step1 (auth/guest): %w", err)
	}
	if err := workspaceStatus(resp1, "step1 (auth/guest)"); err != nil {
		return nil, err
	}
	guestToken := workspaceStr(resp1, "results", "token")
	sn := workspaceStr(resp1, "results", "sn")
	ts := workspaceScalar(resp1, "results", "ts")
	if guestToken == "" || sn == "" || ts == "" {
		return nil, fmt.Errorf("workspace step1 (auth/guest): the answer lacks a token, an sn or a ts (its fields: %v)", workspaceFields(resp1, "results"))
	}
	lg.Printf("workspace: step1 OK, guest token (%d chars)", len(guestToken))

	// Step 2: a session of that guest.
	form2 := url.Values{
		"k":              {workspaceWimDevKey},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {workspaceAssertCaps},
		"events":         {workspaceEvents},
		"a":              {guestToken},
		"ts":             {ts},
		"userSn":         {sn},
		"deviceId":       {deviceID},
	}
	resp2, err := workspacePost(ctx, lg, workspaceAPIBase+"wim/aim/startSession", "application/x-www-form-urlencoded", []byte(form2.Encode()), ua)
	if err != nil {
		return nil, fmt.Errorf("workspace step2 (startSession): %w", err)
	}
	aimsid := workspaceStr(resp2, "response", "data", "aimsid")
	if aimsid == "" {
		return nil, fmt.Errorf("workspace step2 (startSession): no aimsid in the answer (status %s; its fields: %v)", workspaceScalar(resp2, "response", "statusCode"), workspaceFields(resp2, "response"))
	}
	lg.Printf("workspace: step2 OK, aimsid (%d chars)", len(aimsid))

	// Step 3: the call token and the call API server.
	body3, err := json.Marshal(map[string]any{"reqId": uuid.New().String(), "aimsid": aimsid})
	if err != nil {
		return nil, fmt.Errorf("workspace step3 (getAuthToken): %w", err)
	}
	resp3, err := workspacePost(ctx, lg, workspaceAPIBase+"rapi/okcalls/getAuthToken", "application/json", body3, ua)
	if err != nil {
		return nil, fmt.Errorf("workspace step3 (getAuthToken): %w", err)
	}
	if err := workspaceStatus(resp3, "step3 (getAuthToken)"); err != nil {
		return nil, err
	}
	callToken := workspaceStr(resp3, "results", "token")
	if callToken == "" {
		return nil, fmt.Errorf("workspace step3 (getAuthToken): no call token in the answer (its fields: %v)", workspaceFields(resp3, "results"))
	}
	apiServer := workspaceStr(resp3, "results", "apiServer")
	if strings.TrimRight(apiServer, "/") != workspaceOKAPIServer {
		return nil, fmt.Errorf("workspace step3 (getAuthToken): the call API server is not %s (the answer names host %q) — not going on", workspaceOKAPIServer, hostOfWorkspace(apiServer))
	}
	lg.Printf("workspace: step3 OK, call token (%d chars)", len(callToken))

	// Step 4: okcdn's session for that token.
	sessionData, err := json.Marshal(map[string]any{
		"auth_token":     callToken,
		"device_id":      deviceID,
		"version":        3,
		"client_version": 1.1,
		"client_type":    "SDK_JS",
	})
	if err != nil {
		return nil, fmt.Errorf("workspace step4 (auth.anonymLogin): %w", err)
	}
	form4 := url.Values{
		"method":          {"auth.anonymLogin"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"session_data":    {string(sessionData)},
	}
	resp4, err := workspacePost(ctx, lg, workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form4.Encode()), ua)
	if err != nil {
		return nil, fmt.Errorf("workspace step4 (auth.anonymLogin): %w", err)
	}
	if err := okcdnAnswerError(resp4, "step4 (auth.anonymLogin)"); err != nil {
		return nil, err
	}
	sessionKey := workspaceStr(resp4, "session_key")
	if sessionKey == "" {
		return nil, fmt.Errorf("workspace step4 (auth.anonymLogin): no session_key in the answer (its fields: %v)", workspaceFields(resp4))
	}
	lg.Printf("workspace: step4 OK, session_key (%d chars)", len(sessionKey))
	return &workspaceGuest{callToken: callToken, sessionKey: sessionKey, ua: ua}, nil
}

// workspaceHangup takes this mint's guest out of the call. A failure is
// SAID and is nobody's error — the mint's result is the credential.
func workspaceHangup(callID, sessionKey, ua string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	lg := log.New(io.Discard, "", 0)
	form := url.Values{
		"method":          {"vchat.hangupConversation"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"conversationId":  {callID},
		"session_key":     {sessionKey},
		"reason":          {"HUNGUP"},
	}
	resp, status, err := workspacePostStatus(ctx, lg, workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), ua)
	if err == nil {
		err = okcdnAnswerError(resp, "step6 (vchat.hangupConversation)")
	}
	if err == nil && status >= 300 {
		err = fmt.Errorf("workspace step6 (vchat.hangupConversation): HTTP %d (the answer's fields: %v)", status, workspaceFields(resp))
	}
	if err != nil {
		lg.Printf("workspace: the hang-up failed — the guest stays in the call: %v", err)
		return
	}
	lg.Printf("workspace: step6 OK — the hang-up was answered without an error")
}

// workspaceStatus refuses a WorkSpace API answer whose status is not "done".
func workspaceStatus(resp map[string]any, step string) error {
	st, _ := resp["status"].(map[string]any)
	code, ok := st["code"].(float64)
	if ok && int(code) == workspaceStatusOK {
		return nil
	}
	reason, _ := st["reason"].(string)
	if !ok {
		return fmt.Errorf("workspace %s: no status code in the answer (its fields: %v)", step, workspaceFields(resp))
	}
	return fmt.Errorf("workspace %s: status %d %s", step, int(code), truncateWorkspace(reason, 120))
}

// okcdnAnswerError turns an okcdn error object into an error. A captcha is
// said as one, with the answer's field NAMES logged.
func okcdnAnswerError(resp map[string]any, step string) error {
	codeV, has := resp["error_code"]
	if !has {
		return nil
	}
	code, _ := codeV.(float64)
	if int(code) == okcdnCaptchaNeeded {
		log.Printf("workspace: %s — a captcha answer; its fields: %v", step, workspaceFields(resp))
		return &workspaceCaptchaError{step: step}
	}
	msg, _ := resp["error_msg"].(string)
	return fmt.Errorf("workspace %s: okcdn error %d: %s", step, int(code), truncateWorkspace(msg, 120))
}

// workspaceCaptchaError is a captcha asked on the WorkSpace front — the
// solver-based retry paths have no entry here.
type workspaceCaptchaError struct{ step string }

func (e *workspaceCaptchaError) Error() string {
	return "workspace " + e.step + ": a captcha is asked — not solved on this path"
}

func (e *workspaceCaptchaError) Is(target error) bool { return target == ErrWorkspaceCaptcha }

// workspaceStr reads a string at the path; "" when it is not one.
func workspaceStr(resp map[string]any, keys ...string) string {
	var cur any = resp
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	s, _ := cur.(string)
	return s
}

// workspaceScalar reads a string or a number at the path as the text a form
// field carries; "" when it is neither.
func workspaceScalar(resp map[string]any, keys ...string) string {
	var cur any = resp
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// workspaceTURNAddresses extracts turn_server.urls EXACTLY as the answer
// gave them (scheme included). The WorkSpace join names turns:// relays —
// VK's TURNS port speaks plain TURN over TCP, which is how the client
// dials it (the same way anton48 does: the scheme is stripped by the
// pool's dialer, not by the mint).
func workspaceTURNAddresses(resp map[string]any) []string {
	ts, _ := resp["turn_server"].(map[string]any)
	urls, _ := ts["urls"].([]any)
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if s, ok := u.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// workspaceFields lists the field NAMES of the object at the path — what an
// error may say about an answer without quoting a value of it.
func workspaceFields(resp map[string]any, keys ...string) []string {
	var cur any = resp
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	m, _ := cur.(map[string]any)
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// hostOfWorkspace is the host of a URL an answer named, "" when it does not
// parse.
func hostOfWorkspace(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func truncateWorkspace(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// workspacePost is one POST of the WorkSpace front with the web client's
// Origin and Referer. A fresh client per request (the upstream's
// once-on-a-fresh-connection rule).
func workspacePost(ctx context.Context, lg *log.Logger, endpoint, contentType string, body []byte, ua string) (map[string]any, error) {
	resp, _, err := workspacePostStatus(ctx, lg, endpoint, contentType, body, ua)
	return resp, err
}

// workspacePostStatus is workspacePost with the answer's HTTP status.
func workspacePostStatus(ctx context.Context, lg *log.Logger, endpoint, contentType string, body []byte, ua string) (map[string]any, int, error) {
	client := &http.Client{Timeout: 25 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
	// Accept-Encoding is deliberately NOT set: Go's transport adds
	// "gzip" itself and transparently decompresses the answer. Setting it
	// by hand (as the browser-style header list would) disables that, and
	// okcdn compresses its larger answers — a mint then reads compressed
	// bytes as "not JSON" (observed 2026-12-07 on startConversation).
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", workspaceOrigin)
	req.Header.Set("Referer", workspaceReferer)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("the answer is not JSON (HTTP %d, %d bytes; body=%s)", resp.StatusCode, len(raw), truncateWorkspace(string(raw), 300))
	}
	return out, resp.StatusCode, nil
}
