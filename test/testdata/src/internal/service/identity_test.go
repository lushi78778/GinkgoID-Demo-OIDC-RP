package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoveryBoundaries(t *testing.T) {
	for field, value := range map[string]string{"issuer": "https://other.example.org", "authorization_endpoint": "http://example.org/auth", "token_endpoint": "https://other.example.org/token", "jwks_uri": "/relative", "userinfo_endpoint": "#fragment"} {
		t.Run(field, func(t *testing.T) {
			op := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := "https://" + r.Host
				meta := map[string]string{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys", "userinfo_endpoint": base + "/user"}
				if value == "#fragment" {
					meta[field] += value
				} else {
					meta[field] = value
				}
				json.NewEncoder(w).Encode(meta)
			}))
			defer op.Close()
			if _, err := Discover(t.Context(), op.Client(), nil, op.URL, "client", "fixture", "https://rp.example.org/callback"); err == nil {
				t.Fatal("应拒绝异常发现文档")
			}
		})
	}
}

func TestUserInfoBody(t *testing.T) {
	for _, body := range []string{`{}`, `{"sub":"001"}{}`, `{"sub":"001"}` + strings.Repeat(" ", 16<<10)} {
		op := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		d := Service{client: op.Client(), userInfoURL: op.URL}
		_, err := d.fetchUserInfo(t.Context(), "fixture")
		op.Close()
		if err == nil {
			t.Fatal("应拒绝缺少主体、多个 JSON 值或超限的响应")
		}
	}
}
