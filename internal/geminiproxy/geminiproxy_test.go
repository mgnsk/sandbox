package geminiproxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mgnsk/sandbox/internal/apiproxy/apiproxytest"
)

const key = "AIzaSyKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"

func TestAllowPath(t *testing.T) {
	allow := New(key).AllowPath
	for path, want := range map[string]bool{
		"/v1beta/models":                                              true,
		"/v1beta/models/gemini-3.1-pro-preview":                       true,
		"/v1beta/models/gemini-3.1-pro-preview:streamGenerateContent": true,
		"/v1/models/gemini-3.1-pro-preview:generateContent":           true,
		"/v1beta/models/gemini-3.1-pro-preview:countTokens":           true,
		"/v1beta/models/gemini-3.1-pro-preview:batchGenerateContent":  false,
		"/v1beta/files":                             false,
		"/upload/v1beta/files":                      false,
		"/v1beta/cachedContents":                    false,
		"/v1beta/tunedModels":                       false,
		"/v1beta/models/":                           false,
		"/v1beta/models/..":                         false,
		"/v1beta/models/../files":                   false,
		"/v1beta/models//files":                     false,
		"/v1beta/models/x/operations":               false,
		"/v1beta/models/x;y:generateContent":        false,
		"/v1beta/models/x:generateContent\n":        false,
		"/v1beta/models/x:generateContent/../files": false,
		"/v1alpha/models/x:generateContent":         false,
		"/":                                         false,
	} {
		if got := allow(path); got != want {
			t.Errorf("AllowPath(%q) = %v", path, got)
		}
	}
}

func TestRequestsGoUpstreamWithTheRealKeyOnly(t *testing.T) {
	upstream := apiproxytest.NewUpstream(t)
	popups := &apiproxytest.Popups{}
	p := New(key)
	p.Ask = popups.Ask
	upstream.Wire(p)
	client := apiproxytest.Client(apiproxytest.ServeHTTPS(t, p))
	post := func(target string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", "https://"+Host+target, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer sandbox-placeholder")
		req.Header.Set("X-Goog-Api-Key", "sandbox-placeholder")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	const path = "/v1beta/models/gemini-3.1-pro-preview:streamGenerateContent"
	queries := []string{"?alt=sse", "?key=sandbox-placeholder&alt=sse", "?alt=sse&key=a&%6bey=b"}
	for _, query := range queries {
		if status, body := post(path + query); status != 200 {
			t.Fatalf("%s: %d %q", query, status, body)
		}
	}
	if status, body := post("/v1beta/files"); status != 403 || !strings.Contains(body, "path not allowed") {
		t.Errorf("other path: %d %q", status, body)
	}
	seen := upstream.Seen()
	if len(seen) != len(queries) {
		t.Errorf("%d requests reached upstream", len(seen))
	}
	for _, s := range seen {
		if keys := s.Header.Values("X-Goog-Api-Key"); s.Host != Host || s.Path != path+"?alt=sse" ||
			len(keys) != 1 || keys[0] != key || s.Header.Get("Authorization") != "" || string(s.Body) != "{}" {
			t.Errorf("upstream got %+v", s)
		}
	}
	if len(popups.Asked()) != 0 {
		t.Error("asked: a request per turn is too many for popups")
	}
}

func TestOtherHostsAreNotHandled(t *testing.T) {
	upstream := apiproxytest.NewUpstream(t)
	p := New(key)
	upstream.Wire(p)
	client := apiproxytest.Client(apiproxytest.ServeHTTPS(t, p))
	if resp, err := client.Get("https://example.com/v1beta/models"); err == nil {
		resp.Body.Close()
		t.Errorf("answered %s", resp.Status)
	}
	if _, err := p.Route("example.com"); err == nil {
		t.Error("routed")
	}
	if n := len(upstream.Seen()); n != 0 {
		t.Errorf("%d requests reached upstream", n)
	}
}
