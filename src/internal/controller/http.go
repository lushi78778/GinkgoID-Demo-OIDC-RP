package controller

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/service"
)

type demo struct {
	*service.Service
	termsInfo     model.TermsInfo
	publicAccount model.PublicAccount
}

func New(s *service.Service, host string, terms model.TermsInfo, account model.PublicAccount) http.Handler {
	return (&demo{Service: s, termsInfo: terms, publicAccount: account}).routes(host)
}

// 应用版本与候选标签保持一致，独立于协议修订日期。
const appVersion = "v0.1.3-rc.1"

const (
	flowCookie    = "__Host-ginkgoid-demo"
	sessionCookie = "__Host-ginkgoid-demo-session"
)

func (d *demo) routes(host string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", d.home)
	mux.HandleFunc("GET /terms", d.terms)
	mux.HandleFunc("GET /static/app.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, pageFS, "static/app.css")
	})
	mux.HandleFunc("GET /static/session.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, pageFS, "static/session.js")
	})
	mux.HandleFunc("POST /login", d.login)
	mux.HandleFunc("GET /callback", d.callback)
	mux.HandleFunc("GET /session", d.sessionStatus)
	mux.HandleFunc("POST /logout", d.logout)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", demoCSP+"; form-action 'self'")
		if r.Host != host {
			http.Error(w, "请使用已登记的 Demo HTTPS 地址", http.StatusBadRequest)
			return
		}
		// 显式拦截 HEAD，避免首页的续期逻辑处理探测请求。
		if r.Method == http.MethodHead {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *demo) home(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		var message string
		if r.URL.Query().Get("authorization_ended") == "1" {
			message = "授权已失效。请通过 GinkgoID 重新登录并确认授权。"
		}
		d.render(w, http.StatusOK, nil, message, "")
		return
	}
	user, err := d.CheckSession(r.Context(), cookie.Value, time.Now())
	if errors.Is(err, service.ErrDemoNeedsRenewal) {
		d.startFlow(w, r, &cookie.Value)
		return
	}
	if errors.Is(err, model.ErrDemoSessionInvalid) {
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			d.databaseError(w, err)
			return
		}
		d.render(w, http.StatusOK, nil, "授权已失效。请通过 GinkgoID 重新登录并确认授权。", "")
		return
	}
	if err != nil {
		d.render(w, http.StatusServiceUnavailable, nil, "暂时无法核验登录状态，请刷新重试。", "")
		return
	}
	if user.AuthTimestamp > 0 {
		t := time.Unix(user.AuthTimestamp, 0).In(time.FixedZone("UTC+8", 8*60*60))
		user.AuthTime = t.Format("2006-01-02 15:04:05")
		user.AuthTimeRFC3339 = t.Format(time.RFC3339)
	}
	d.render(w, http.StatusOK, user, "", demoLogoutCSRF(cookie.Value))
}

func (d *demo) login(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != d.Origin {
		d.render(w, http.StatusForbidden, nil, "请从 Demo 首页发起登录。", "")
		return
	}
	d.startFlow(w, r, nil)
}

func (d *demo) startFlow(w http.ResponseWriter, r *http.Request, renewal *string) {
	var oldKey string
	if old, err := r.Cookie(flowCookie); err == nil {
		oldKey = old.Value
	}
	var flowLimit *service.FlowLimitError
	key, location, err := d.StartFlow(r.Context(), oldKey, renewal, time.Now())
	if errors.As(err, &flowLimit) {
		w.Header().Set("Retry-After", strconv.FormatInt(flowLimit.RetryAfterSeconds, 10))
		d.render(w, http.StatusTooManyRequests, nil,
			fmt.Sprintf("%s。请在 %d 秒后重试。", flowLimit.Error(), flowLimit.RetryAfterSeconds), "")
		return
	} else if err != nil {
		d.databaseError(w, err)
		return
	}
	setDemoCookie(w, flowCookie, key, int(service.FlowTTL.Seconds()))
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func setDemoCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (d *demo) callback(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	cookie, cookieErr := r.Cookie(flowCookie)
	if err != nil || cookieErr != nil || len(query["state"]) != 1 || len(query["iss"]) != 1 || query.Get("iss") != d.Issuer {
		d.render(w, http.StatusBadRequest, nil, "登录回调无效，请重新登录。", "")
		return
	}

	flow, err := d.ConsumeFlow(r.Context(), cookie.Value, query.Get("state"), time.Now())
	if errors.Is(err, service.ErrFlowUnavailable) {
		d.render(w, http.StatusBadRequest, nil, "登录已过期或回调不匹配，请重新登录。", "")
		return
	}
	if err != nil {
		d.databaseError(w, err)
		return
	}
	setDemoCookie(w, flowCookie, "", -1)
	var oldKey string
	if c, err := r.Cookie(sessionCookie); err == nil {
		oldKey = c.Value
	}
	renewing := len(flow.RenewalSession) != 0
	if renewing && !service.MatchesRenewal(flow, oldKey) {
		d.render(w, http.StatusBadRequest, nil, "续接会话已变更，请返回首页。", "")
		return
	}
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		if renewing {
			d.endRenewal(w, r, oldKey)
			return
		}
		d.render(w, http.StatusBadRequest, nil, "登录或授权未完成，请重新登录。", "")
		return
	}

	ctx := r.Context()
	result, err := d.UserProfile(ctx, query.Get("code"), flow)
	if err != nil {
		log.Print(err)
		d.render(w, http.StatusBadGateway, nil, "登录校验失败，请重新发起登录。", "")
		return
	}
	key, err := d.EstablishSession(r.Context(), oldKey, *result, renewing, time.Now())
	if renewing && errors.Is(err, model.ErrDemoSessionInvalid) {
		d.endRenewal(w, r, oldKey)
		return
	}
	if err != nil {
		d.databaseError(w, err)
		return
	}
	if !renewing {
		setDemoCookie(w, sessionCookie, key, int(service.SessionTTL.Seconds()))
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *demo) logout(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != d.Origin {
		d.render(w, http.StatusForbidden, nil, "请从 Demo 页面退出。", "")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			d.render(w, http.StatusBadRequest, nil, "表单格式无效。", "")
			return
		}
		if !verifyDemoLogoutCSRF(cookie.Value, r.PostFormValue("csrf")) {
			d.render(w, http.StatusForbidden, nil, "请刷新 Demo 页面后退出。", "")
			return
		}
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			d.databaseError(w, err)
			return
		}
	} else {
		setDemoCookie(w, sessionCookie, "", -1)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func demoLogoutCSRF(sessionValue string) string {
	mac := hmac.New(sha256.New, []byte(sessionValue))
	_, _ = mac.Write([]byte("POST:/logout"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyDemoLogoutCSRF(sessionValue, provided string) bool {
	expected := demoLogoutCSRF(sessionValue)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

//go:embed templates/*.html static/*
var pageFS embed.FS

const demoCSP = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

var page = template.Must(template.ParseFS(pageFS, "templates/index.html"))

func (d *demo) render(w http.ResponseWriter, status int, user *model.Profile, message, logoutCSRF string) {
	var buf bytes.Buffer
	data := struct {
		Profile       *model.Profile
		Issuer        string
		Message       string
		PublicAccount model.PublicAccount
		LogoutCSRF    string
		Version       string
	}{user, d.Issuer, message, d.publicAccount, logoutCSRF, appVersion}
	if err := page.Execute(&buf, data); err != nil {
		log.Print("渲染 Demo 页面失败")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// 表单导航在 no-referrer 策略下会把 Origin 序列化为 null。页面只公开站点来源，保留 POST 的同源校验。
	w.Header().Set("Referrer-Policy", "strict-origin")
	formAction := "'self'"
	if d.Issuer != "" {
		// 首页与错误页复用登录表单，浏览器可能对 POST 后的跳转继续应用 form-action。
		formAction += " " + d.Issuer
	}
	w.Header().Set("Content-Security-Policy", demoCSP+"; form-action "+formAction)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (d *demo) databaseError(w http.ResponseWriter, err error) {
	log.Printf("Demo 数据库操作失败：%v", err)
	d.render(w, http.StatusInternalServerError, nil, "暂时无法读取资料，请稍后重试。", "")
}
