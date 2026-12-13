package service

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
)

func TestSessionVerificationBoundary(t *testing.T) {
	ctx := t.Context()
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
	var calls atomic.Int32
	op := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.Header.Get("Authorization") {
		case "Bearer first":
			io.WriteString(w, `{"sub":"001","preferred_username":"old"}`)
		case "Bearer second":
			io.WriteString(w, `{"sub":"001","preferred_username":"new"}`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer op.Close()
	d := Service{Repository: dao.Repository{DB: db, TokenCipher: aead}, Issuer: op.URL, userInfoURL: op.URL, client: op.Client(), VerifyCacheTTL: 15 * time.Second}
	now := time.Now()
	user := model.AuthenticatedUser{Profile: model.Profile{Issuer: op.URL, Subject: "001"}, AccessToken: "first", TokenExpiry: now.Add(5 * time.Second)}
	key, err := d.EstablishSession(ctx, "", user, false, now)
	if err != nil {
		t.Fatal(err)
	}
	d.Issuer = "https://other.example.org"
	if _, err := d.CheckSession(ctx, key, now); !errors.Is(err, model.ErrDemoSessionInvalid) || calls.Load() != 0 {
		t.Fatal("其他 issuer 的会话不能调用 UserInfo")
	}
	d.Issuer = op.URL
	for range 2 {
		if s, err := d.CheckSession(ctx, key, now); err != nil || s.Username != "old" {
			t.Fatalf("首次复核异常 %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("相同令牌应命中缓存")
	}
	now = now.Add(6 * time.Second)
	if _, err := d.CheckSession(ctx, key, now); !errors.Is(err, ErrDemoNeedsRenewal) {
		t.Fatal("缓存不得延长令牌期限")
	}
	user.TokenExpiry = now.Add(9 * time.Hour)
	user.AccessToken = "second"
	user.Subject = "002"
	if _, err := d.EstablishSession(ctx, key, user, true, now); !errors.Is(err, model.ErrDemoSessionInvalid) {
		t.Fatal("续期不得更换主体")
	}
	user.Subject = "001"
	if _, err := d.EstablishSession(ctx, key, user, true, now); err != nil {
		t.Fatal(err)
	}
	if s, err := d.CheckSession(ctx, key, now); err != nil || s.Username != "new" || calls.Load() != 2 {
		t.Fatalf("续期后须重新复核 %v", err)
	}
	user.AccessToken = "unavailable"
	if _, err := d.EstablishSession(ctx, key, user, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckSession(ctx, key, now); err == nil || errors.Is(err, model.ErrDemoSessionInvalid) {
		t.Fatal("远端临时故障应保留会话")
	}
	if _, err := d.CheckSession(ctx, key, now.Add(SessionTTL)); !errors.Is(err, model.ErrDemoSessionInvalid) {
		t.Fatal("续期不得延长本站会话")
	}
}
