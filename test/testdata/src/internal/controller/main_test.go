package controller

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/service"
	"golang.org/x/oauth2"
)

func TestPublicDemoAccount(t *testing.T) {
	const host = "rp.localhost:8443"
	app := &demo{Service: &service.Service{Issuer: "https://id.example.org"}}
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		app.routes(host).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil))
		return w
	}
	if rec := get(); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `id="public-account"`) {
		t.Fatalf("空配置时演示账号区域应隐藏: %d", rec.Code)
	}
	app.publicAccount = model.PublicAccount{Username: "example-user", Password: "test<example>password"}
	rec := get()
	for _, want := range []string{`id="public-account"`, "example-user", "test&lt;example&gt;password", `method="post" action="/login"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("演示首页缺少 %q", want)
		}
	}
}

func TestDemoTerms(t *testing.T) {
	const host = "rp.localhost:8443"
	app := &demo{Service: &service.Service{}, termsInfo: model.TermsInfo{
		Operator: "示例运营者", Contact: "rp@example.org",
		Distribution: "境外服务商 Cloudflare 提供访问分发",
	}}
	w := httptest.NewRecorder()
	app.routes(host).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host+"/terms", nil))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("协议响应状态 %d，缓存设置 %q", w.Code, w.Header().Get("Cache-Control"))
	}
	for _, want := range []string{"本站提供免费的统一登录演示", "v20261213", "2026-12-13", "示例运营者", "rp@example.org", "Cloudflare"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("协议缺少 %q", want)
		}
	}
}

func TestDemoLogin(t *testing.T) {
	const (
		clientID     = "demo-client"
		clientSecret = "demo-client-secret"
		host         = "rp.localhost:8443"
		redirectURI  = "https://" + host + "/callback"
		subject      = "demo-user-id"
		accessToken  = "demo-access-token"
	)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signingKey := jose.JSONWebKey{Key: key, KeyID: "test-key", Algorithm: string(jose.RS256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var published atomic.Pointer[jose.JSONWebKey]
	public := signingKey.Public()
	published.Store(&public)
	var jwksRequests atomic.Int32
	type exchange struct{ challenge, idToken string }
	var pending atomic.Pointer[exchange]
	var userInfoSubject atomic.Value
	var revoked atomic.Bool
	userInfoSubject.Store(subject)
	op := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "userinfo_endpoint": issuer + "/userinfo",
				"jwks_uri": issuer + "/jwks.json", "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks.json":
			jwksRequests.Add(1)
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*published.Load()}})
		case "/token":
			client, secret, ok := r.BasicAuth()
			request := pending.Load()
			if r.Method != http.MethodPost || !ok || client != clientID || secret != clientSecret ||
				request == nil || r.FormValue("code") != "demo-code" ||
				r.FormValue("redirect_uri") != redirectURI ||
				oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != request.challenge {
				http.Error(w, "invalid exchange", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"token_type": "Bearer", "access_token": accessToken, "id_token": request.idToken, "expires_in": 600,
			})
		case "/userinfo":
			if revoked.Load() || r.Header.Get("Authorization") != "Bearer "+accessToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"sub": userInfoSubject.Load(), "preferred_username": "<Demo>",
				"email": "test@example.org",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer op.Close()

	path := filepath.Join(t.TempDir(), "demo.db")
	ctx := context.Background()
	db, err := dao.OpenDatabase(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := service.Discover(ctx, op.Client(), db, op.URL, clientID, clientSecret, redirectURI)
	if err != nil {
		t.Fatal(err)
	}
	app := &demo{Service: sv}
	t.Cleanup(func() { _ = app.Repository.DB.Close() })
	router := app.routes(host)
	for _, tt := range []struct {
		name, tokenNonce, userInfoSub string
		claim                         string
		value                         any
		rotate                        bool
		status                        int
	}{
		{name: "verified user", userInfoSub: subject, status: http.StatusSeeOther},
		{name: "rotated key", rotate: true, userInfoSub: subject, status: http.StatusSeeOther},
		{name: "wrong issuer", claim: "iss", value: "https://other.example.org", userInfoSub: subject, status: http.StatusBadGateway},
		{name: "wrong audience", claim: "aud", value: "other", userInfoSub: subject, status: http.StatusBadGateway},
		{name: "expired", claim: "exp", value: 1, userInfoSub: subject, status: http.StatusBadGateway},
		{name: "future issuance", claim: "iat", value: time.Now().Add(time.Hour).Unix(), userInfoSub: subject, status: http.StatusBadGateway},
		{name: "wrong token hash", claim: "at_hash", value: "invalid", userInfoSub: subject, status: http.StatusBadGateway},
		{name: "revoked authorization", userInfoSub: subject, status: http.StatusSeeOther},
		{name: "wrong nonce", tokenNonce: "wrong-nonce", userInfoSub: subject, status: http.StatusBadGateway},
		{name: "wrong UserInfo subject", userInfoSub: "other-user", status: http.StatusBadGateway},
	} {
		t.Run(tt.name, func(t *testing.T) {
			userInfoSubject.Store(tt.userInfoSub)
			login := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "https://"+host+"/login", nil)
			request.Header.Set("Origin", "https://"+host)
			router.ServeHTTP(login, request)
			if login.Code != http.StatusSeeOther {
				t.Fatalf("login status = %d", login.Code)
			}
			location, err := login.Result().Location()
			if err != nil {
				t.Fatal(err)
			}
			query := location.Query()
			if query.Get("code_challenge_method") != "S256" || query.Get("scope") != "openid profile" ||
				query.Get("redirect_uri") != redirectURI || query.Get("nonce") == "" || query.Get("state") == "" {
				t.Fatal("invalid authorize parameters")
			}
			Nonce := query.Get("nonce")
			if tt.tokenNonce != "" {
				Nonce = tt.tokenNonce
			}
			now := time.Now()
			before := jwksRequests.Load()
			if tt.rotate {
				next, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				rotated := jose.JSONWebKey{Key: next, KeyID: "rotated", Algorithm: string(jose.RS256), Use: "sig"}
				signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rotated}, nil)
				if err != nil {
					t.Fatal(err)
				}
				pub := rotated.Public()
				published.Store(&pub)
			}
			claims := map[string]any{
				"iss": op.URL, "sub": subject, "aud": clientID, "nonce": Nonce,
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "auth_time": now.Unix(),
			}
			if tt.claim != "" {
				claims[tt.claim] = tt.value
			}
			idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			pending.Store(&exchange{challenge: query.Get("code_challenge"), idToken: idToken})
			cookies := login.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("invalid flow cookie")
			}

			callbackWithIss := func(State, iss string) *httptest.ResponseRecorder {
				response := httptest.NewRecorder()
				raw := redirectURI + "?code=demo-code&state=" + url.QueryEscape(State)
				if iss != "" {
					raw += "&iss=" + url.QueryEscape(iss)
				}
				request := httptest.NewRequest(http.MethodGet, raw, nil)
				request.AddCookie(cookies[0])
				router.ServeHTTP(response, request)
				return response
			}
			callback := func(State string) *httptest.ResponseRecorder {
				return callbackWithIss(State, op.URL)
			}
			if response := callbackWithIss(query.Get("state"), "https://evil.example.org"); response.Code != http.StatusBadRequest {
				t.Fatalf("wrong iss status = %d", response.Code)
			}
			if response := callback("wrong-state"); response.Code != http.StatusBadRequest {
				t.Fatalf("invalid state status = %d", response.Code)
			}
			for _, extra := range []string{"&state=duplicate", "&iss=duplicate"} {
				req := httptest.NewRequest(http.MethodGet, redirectURI+"?code=demo-code&state="+url.QueryEscape(query.Get("state"))+"&iss="+url.QueryEscape(op.URL)+extra, nil)
				req.AddCookie(cookies[0])
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatal("必须拒绝重复回调字段")
				}
			}
			response := callback(query.Get("state"))
			if tt.rotate && jwksRequests.Load() <= before {
				t.Fatal("轮换后应重新读取 JWKS")
			}
			if tt.status != http.StatusSeeOther {
				for _, cookie := range response.Result().Cookies() {
					if cookie.Name == sessionCookie {
						t.Fatal("校验失败不得签发会话")
					}
				}
			}
			if response.Code != tt.status {
				t.Fatalf("callback status = %d, want %d", response.Code, tt.status)
			}
			body := response.Body.String()
			if tt.status == http.StatusSeeOther {
				if response.Header().Get("Location") != "/" {
					t.Fatal("callback should redirect to the home page")
				}
				var revoke func()
				if tt.name == "revoked authorization" {
					revoke = func() { revoked.Store(true) }
					defer revoked.Store(false)
				}
				body = verifyDemoSession(t, app, host, path, response.Result().Cookies(), subject, op.URL, revoke)
			}
			for _, secret := range []string{clientSecret, idToken, accessToken, "test@example.org"} {
				if strings.Contains(body, secret) {
					t.Fatal("private value present in response")
				}
			}
			if response := callback(query.Get("state")); response.Code != http.StatusBadRequest {
				t.Fatalf("replayed callback status = %d", response.Code)
			}
		})
	}
}

func TestExpiredAccessTokenRequiresFreshConsentForRenewal(t *testing.T) {
	const host = "rp.localhost:8443"
	ctx := context.Background()
	db, err := dao.OpenDatabase(ctx, filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	app := &demo{
		Service: &service.Service{Repository: dao.Repository{DB: db, TokenCipher: aead}, Issuer: "https://id.example.org", Origin: "https://" + host,
			OAuth: oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://id.example.org/authorize"}}},
	}
	user := model.AuthenticatedUser{
		Profile:     model.Profile{Issuer: app.Issuer, Subject: "066001"},
		AccessToken: "test-expired-token", TokenExpiry: time.Now().Add(-time.Minute),
	}
	session := &http.Cookie{Name: sessionCookie, Value: "test-demo-session"}
	if err := app.Repository.SaveSession(ctx, session.Value, "", user, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	router := app.routes(host)
	request := func(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, app.Origin+path, nil)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	start := request("/", session)
	location, err := start.Result().Location()
	if start.Code != http.StatusSeeOther || err != nil || location.Query().Get("prompt") != "none" {
		t.Fatalf("expired access token should trigger a silent authorization request: %d", start.Code)
	}
	flow := start.Result().Cookies()[0]
	result := request("/callback?error=consent_required&state="+url.QueryEscape(location.Query().Get("state"))+"&iss="+url.QueryEscape(app.Issuer), flow, session)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/?authorization_ended=1" {
		t.Fatalf("silent authorization failure should clear the session: %d", result.Code)
	}
	if got := request("/session", session); got.Code != http.StatusUnauthorized {
		t.Fatalf("old session after failed renewal: %d", got.Code)
	}
}

func verifyDemoSession(t *testing.T, app *demo, host, path string, cookies []*http.Cookie, subject, issuer string, revoke func()) string {
	t.Helper()
	var session *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookie && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteLaxMode {
			session = c
		}
	}
	if session == nil {
		t.Fatal("missing secure session cookie")
	}
	if err := app.Repository.DB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := dao.OpenDatabase(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	app.Repository.DB = db
	router := app.routes(host)
	request := func(method, path, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+host+path, nil)
		r.AddCookie(session)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if got := request(http.MethodPost, "/logout", "https://other.example.org"); got.Code != http.StatusForbidden {
		t.Fatalf("cross-origin logout status = %d", got.Code)
	}
	got := request(http.MethodGet, "/", "")
	body := got.Body.String()
	if got.Code != http.StatusOK || !strings.Contains(body, "&lt;Demo&gt;") ||
		!strings.Contains(body, subject) || !strings.Contains(body, issuer) {
		t.Fatal("verified user info missing after reopening SQLite")
	}
	if got := request(http.MethodGet, "/session", ""); got.Code != http.StatusNoContent {
		t.Fatalf("active session status = %d", got.Code)
	}
	if revoke != nil {
		revoke()
		if got := request(http.MethodGet, "/session", ""); got.Code != http.StatusUnauthorized {
			t.Fatalf("revoked session status = %d", got.Code)
		}
		revokePage := request(http.MethodGet, "/", "")
		if strings.Contains(revokePage.Body.String(), subject) {
			t.Fatal("profile remains available after revocation")
		}
		return body
	}
	if got := request(http.MethodPost, "/logout", "https://"+host); got.Code != http.StatusForbidden {
		t.Fatalf("missing csrf logout status = %d", got.Code)
	}
	logoutReq := httptest.NewRequest(http.MethodPost, "https://"+host+"/logout", strings.NewReader(url.Values{"csrf": {demoLogoutCSRF(session.Value)}}.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Origin", "https://"+host)
	logoutReq.AddCookie(session)
	logoutRes := httptest.NewRecorder()
	router.ServeHTTP(logoutRes, logoutReq)
	if logoutRes.Code != http.StatusSeeOther {
		t.Fatalf("logout status = %d", logoutRes.Code)
	}
	if got := request(http.MethodGet, "/", ""); strings.Contains(got.Body.String(), subject) {
		t.Fatal("profile remains available after logout")
	}
	return body
}

func TestSecurityHeadersAndHeadRejected(t *testing.T) {
	const host = "rp.localhost:8443"
	app := &demo{Service: &service.Service{Issuer: "https://id.example.org", Origin: "https://" + host}}
	router := app.routes(host)

	getRes := httptest.NewRecorder()
	router.ServeHTTP(getRes, httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil))
	if getRes.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", getRes.Code)
	}
	if !strings.Contains(getRes.Body.String(), appVersion) || !strings.Contains(getRes.Body.String(), `href="https://github.com/lushi78778/GinkgoID-Demo-OIDC-RP"`) {
		t.Fatal("首页应展示版本和 RP 仓库链接")
	}
	if getRes.Header().Get("X-Frame-Options") != "DENY" || getRes.Header().Get("Referrer-Policy") != "strict-origin" {
		t.Fatalf("missing security headers: XFO=%q RP=%q", getRes.Header().Get("X-Frame-Options"), getRes.Header().Get("Referrer-Policy"))
	}
	if !strings.Contains(getRes.Header().Get("Content-Security-Policy"), "form-action 'self' https://id.example.org") {
		t.Fatal("首页表单的跳转应允许已配置的 OP")
	}
	style := httptest.NewRecorder()
	router.ServeHTTP(style, httptest.NewRequest(http.MethodGet, "https://"+host+"/static/app.css", nil))
	if style.Code != http.StatusOK || style.Header().Get("Referrer-Policy") != "no-referrer" || !strings.HasPrefix(style.Header().Get("Content-Type"), "text/css") ||
		!strings.Contains(style.Body.String(), ".site-nav") {
		t.Fatalf("Demo 自带样式未正确返回: status=%d, content-type=%q", style.Code, style.Header().Get("Content-Type"))
	}

	headRes := httptest.NewRecorder()
	router.ServeHTTP(headRes, httptest.NewRequest(http.MethodHead, "https://"+host+"/login", nil))
	if headRes.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD /login status = %d, want 405", headRes.Code)
	}
	for _, tt := range []struct {
		method, origin string
		status         int
	}{
		{http.MethodGet, "", http.StatusMethodNotAllowed},
		{http.MethodPost, "", http.StatusForbidden},
		{http.MethodPost, "null", http.StatusForbidden},
		{http.MethodPost, "https://elsewhere.example.org", http.StatusForbidden},
	} {
		res := httptest.NewRecorder()
		req := httptest.NewRequest(tt.method, "https://"+host+"/login", nil)
		if tt.origin != "" {
			req.Header.Set("Origin", tt.origin)
		}
		router.ServeHTTP(res, req)
		if res.Code != tt.status {
			t.Errorf("%s /login origin=%q: status=%d, want %d", tt.method, tt.origin, res.Code, tt.status)
		}
		if tt.status == http.StatusForbidden && (!strings.Contains(res.Header().Get("Content-Security-Policy"), "form-action 'self' https://id.example.org") ||
			res.Header().Get("Referrer-Policy") != "strict-origin") {
			t.Error("登录错误页应保留可用的重试表单策略")
		}
	}
}

func TestTermsVersion(t *testing.T) {
	for _, tc := range []struct {
		version, want string
		dated         bool
	}{
		{"auto", "v20261213", true},
		{"2024-02-29", "v20240229", true},
		{"local-draft", "演示协议草稿", false},
		{"custom<1>", "custom&lt;1&gt;", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			app := &demo{termsInfo: model.TermsInfo{Version: tc.version}}
			w := httptest.NewRecorder()
			app.terms(w, httptest.NewRequest(http.MethodGet, "/terms", nil))
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, tc.want) || strings.Contains(body, "<time datetime=") != tc.dated {
				t.Fatal("协议版本或修订日期展示不正确")
			}
		})
	}
}
