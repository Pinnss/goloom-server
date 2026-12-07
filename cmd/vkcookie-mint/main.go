// vkcookie-mint — smoke-test the logged-in (cookie) VK credential mint.
//
// VK closed anonymous call join; the logged-in path (internal/sfu/vkcalls
// cookie.go, ported from anton48/vk-turn-proxy-ios) is the fallback. This
// binary drives that path once against the production API so an operator
// can verify the recipe with their own burner account before trusting it
// in the clients:
//
//	go run ./cmd/vkcookie-mint \
//	  -link "https://vk.com/call/join/AmMgBmKMd6Wei0nBvp0uQC7IGgltlMzwNvmOKKb9hGU" \
//	  -cookie "remixsid=…; p=…"
//
// The cookie pair is harvested by logging into vk.ru in a browser (or by
// the app's own login WebView); both cookies must come from the same
// logged-in session.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Pinnss/goloom-server/internal/sfu/vkcalls"
)

func main() {
	link := flag.String("link", "", "VK call join link (https://vk.com/call/join/<id>)")
	cookie := flag.String("cookie", "", "Cookie header of the logged-in session: \"remixsid=…; p=…\"")
	workspace := flag.Bool("workspace", false, "create a VK WorkSpace call as a guest and print its link (no login)")
	wslink := flag.String("workspace-link", "", "guest-join a VK WorkSpace call (https://calls.myteam.mail.ru/join/<code>) and print its TURN credentials")
	timeout := flag.Duration("timeout", 60*time.Second, "overall deadline")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	lg := log.New(os.Stderr, "[vkcookie-mint] ", log.LstdFlags|log.Lmicroseconds)

	if *workspace {
		res, err := vkcalls.CreateWorkspaceCall(ctx, lg, "vkcookie-mint")
		if err != nil {
			lg.Fatalf("workspace create failed: %v", err)
		}
		fmt.Println(res)
		return
	}

	if *wslink != "" {
		code, ok := vkcalls.IsWorkspaceLink(*wslink)
		if !ok {
			lg.Fatalf("not a WorkSpace call link: %q", *wslink)
		}
		res, err := vkcalls.WorkspaceAuth(ctx, lg, vkcalls.WorkspaceAuthSpec{
			Code: code, Name: "vkcookie-mint", Device: uuid.NewString(),
		})
		if err != nil {
			lg.Fatalf("workspace mint failed: %v", err)
		}
		fmt.Printf("turn_user:    %s\n", res.TurnUser)
		fmt.Printf("turn_pass:    %s\n", res.TurnPass)
		for i, u := range res.TurnURLs {
			fmt.Printf("turn_url[%d]:  %s\n", i, u)
		}
		return
	}

	if *link == "" || *cookie == "" {
		fmt.Fprintln(os.Stderr, "usage: vkcookie-mint -link <vk-call-link> -cookie \"remixsid=…; p=…\"")
		fmt.Fprintln(os.Stderr, "   or: vkcookie-mint -workspace")
		os.Exit(2)
	}
	shortID := shortIDFromLink(*link)
	if shortID == "" {
		fmt.Fprintf(os.Stderr, "cannot extract a call id from %q (want /call/join/<id> or /join/<id>)\n", *link)
		os.Exit(2)
	}

	res, err := vkcalls.DoAuthWithCookies(ctx, lg, vkcalls.CookieAuthSpec{
		ShortID:      shortID,
		CookieHeader: *cookie,
		DeviceID:     uuid.NewString(),
	})
	if err != nil {
		lg.Fatalf("mint failed: %v", err)
	}

	fmt.Printf("peer_id:      %s\n", res.PeerID)
	fmt.Printf("call_id:      %s\n", res.CallID)
	fmt.Printf("turn_user:    %s\n", res.TurnUser)
	fmt.Printf("turn_pass:    %s\n", res.TurnPass)
	for i, u := range res.TurnURLs {
		fmt.Printf("turn_url[%d]:  %s\n", i, u)
	}
}

// shortIDFromLink extracts the bare call id from a VK join link. Same
// logic as the clients' parsers.
func shortIDFromLink(meetingURL string) string {
	for _, marker := range []string{"/call/join/", "/join/"} {
		if i := strings.Index(meetingURL, marker); i >= 0 {
			rest := meetingURL[i+len(marker):]
			if j := strings.IndexAny(rest, "?#/"); j >= 0 {
				rest = rest[:j]
			}
			return rest
		}
	}
	return ""
}
