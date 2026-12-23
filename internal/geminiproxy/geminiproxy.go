// Package geminiproxy is gemini-api-proxy, the sandbox's Gemini API guard:
// the Antigravity CLI (agy) inside, or any other client, on an API key that
// never enters the sandbox.
//
//	sandbox-bin gemini-api-proxy   (the key on guard.SecretFD)
//
// It runs outside the sandbox as an intercepting HTTPS_PROXY on the host's
// loopback, which the launcher maps into the sandbox. Clients inside have a
// placeholder in GEMINI_API_KEY and reach it via the router
// (internal/router). This proxy (the mechanics are apiproxy's):
//
//   - forwards only the listing of models and their generation and token
//     counting methods, to generativelanguage.googleapis.com over HTTPS -
//     nothing else the key could do, like the Files, Caching or Batch APIs;
//   - drops the client's credentials (Authorization, x-goog-api-key, ?key=)
//     and adds the real key as x-goog-api-key;
//   - asks nothing: agy makes a request per turn, too many for popups.
//
// The key is the one its token command printed at start
// (guards.geminiApiKey.tokenCommand, from the user's config or an approved
// .sandbox.yml), piped in by the launcher and kept in memory only.
package geminiproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/mgnsk/sandbox/internal/apiproxy"
	"github.com/mgnsk/sandbox/internal/guard"
	"github.com/mgnsk/sandbox/internal/tokens"
)

// Host is the Gemini API's, the one this guard takes.
const Host = "generativelanguage.googleapis.com"

// The models, one of them, and its methods agy uses.
var paths = regexp.MustCompile(
	`^/v1(beta)?/models(/[A-Za-z0-9_-][A-Za-z0-9._-]*(:(generateContent|streamGenerateContent|countTokens))?)?$`)

// New is the Gemini API guard with key.
func New(key string) *apiproxy.Proxy {
	return &apiproxy.Proxy{Guard: apiproxy.Guard{
		Name:    "gemini-api-proxy",
		Handles: func(host string) bool { return host == Host },
		Route: func(host string) (apiproxy.Route, error) {
			if host != Host {
				return apiproxy.Route{}, fmt.Errorf("host not allowed: %s", host)
			}
			return apiproxy.Route{Host: Host, Header: http.Header{"X-Goog-Api-Key": {key}}}, nil
		},
		AllowPath:   paths.MatchString,
		Describe:    func(*http.Request, string) (string, error) { return "", nil },
		DropHeaders: []string{"X-Goog-Api-Key"},
		DropQuery:   []string{"key"},
	}}
}

// Run serves on the launcher's listener until stopped, with the key the
// launcher piped in.
func Run(ctx context.Context) error {
	secret, err := guard.Secret()
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(secret))
	if !tokens.Valid(key) {
		return errors.New("the launcher's key isn't one")
	}
	return apiproxy.RunHTTPS(ctx, New(key), Host)
}
