// VK calls.start — create a call from the user's own account.
//
// Since ~2026-08-03 VK ends a call the moment the person who created it
// in a browser leaves, so an operator-minted link dies as soon as its
// tab closes (anton48 GitHub issue #69). A call started through the API
// survives with nobody in it — that is how the client mints a link that
// keeps working. Mirrors anton48/vk-turn-proxy-ios VKCallsAPI.swift.
//
// The access token is obtained in the app's create-call WebView via the
// VK OAuth implicit flow (oauth.vk.ru/authorize, client_id 6287487,
// scope=calls) from the saved VK login; it is used here once and then
// forgotten — never stored, never logged.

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
	"strings"
	"time"

	"github.com/Pinnss/goloom-server/pkg/vkauth"
)

// callsStartHosts is api.vk.ru first with api.vk.com as the fallback —
// VK's domain migration is not finished and the hand-verified run used
// vk.com. A var so tests can point it at a fake server. A VK-level error
// is a real ANSWER and stops the walk; only a transport failure moves to
// the next host (same rule as anton48).
var callsStartHosts = []string{"https://api.vk.ru", "https://api.vk.com"}

// CreateCall mints a new VK call from the user's own account and returns
// the join link exactly as VK produced it (vk.com or vk.ru — both are
// accepted downstream by the link parsers).
func CreateCall(ctx context.Context, lg *log.Logger, accessToken string) (string, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return "", errors.New("calls.start: empty access token")
	}

	// One browser profile for the request — same rule as everywhere else
	// in this package: a bare-bot UA is a bot signal.
	ua := vkauth.PickProfile().UserAgent
	client := &http.Client{Timeout: 20 * time.Second}

	var lastErr error
	for _, host := range callsStartHosts {
		link, err := startCallOnce(ctx, client, lg, host, ua, accessToken)
		if err == nil {
			return link, nil
		}
		lastErr = err
		var vkErr *callsStartVKError
		if errors.As(err, &vkErr) {
			// VK said no — retrying on the other host would only ask the
			// same question again.
			break
		}
		lg.Printf("calls.start on %s failed (%v); trying the next host", host, err)
	}
	return "", lastErr
}

// callsStartVKError is a VK-level refusal — a real answer, not a
// transport problem.
type callsStartVKError struct {
	Code    int
	Message string
}

func (e *callsStartVKError) Error() string {
	return fmt.Sprintf("VK error %d: %s", e.Code, e.Message)
}

func startCallOnce(ctx context.Context, c *http.Client, lg *log.Logger, host, ua, accessToken string) (string, error) {
	u := host + "/method/calls.start?v=" + vkAPIVersion + "&access_token=" + url.QueryEscape(accessToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ua)

	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("http %d: %s", resp.StatusCode, snippet(body))
	}

	var out struct {
		Response struct {
			JoinLink string `json:"join_link"`
		} `json:"response"`
		Error *vkAPIError `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("json: %w (body=%s)", err, snippet(body))
	}
	if out.Error != nil {
		return "", &callsStartVKError{Code: out.Error.ErrorCode, Message: out.Error.ErrorMsg}
	}
	if out.Response.JoinLink == "" {
		return "", fmt.Errorf("no join_link in response: %s", snippet(body))
	}
	lg.Printf("calls.start: call created via %s", host)
	return out.Response.JoinLink, nil
}
