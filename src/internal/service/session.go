package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
)

var ErrDemoNeedsRenewal = errors.New("访问令牌已到期")

type cachedVerification struct {
	tokenHash [sha256.Size]byte
	username  string
	ExpiresAt time.Time
}

// CheckSession 只向控制器返回展示资料。临时故障交给调用方重试，不能据此删除会话。
func (d *Service) CheckSession(ctx context.Context, key string, now time.Time) (*model.Profile, error) {
	session, token, err := d.Repository.LoadSession(ctx, key, now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, model.ErrDemoSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	// 更换身份服务后，禁止把旧会话的访问令牌发送到新端点。
	if session.Issuer != d.Issuer {
		return nil, model.ErrDemoSessionInvalid
	}
	if session.TokenExpiresAt <= now.Unix() {
		return nil, ErrDemoNeedsRenewal
	}
	// 静默续期沿用 Cookie，缓存只对本次核验过的令牌有效。
	tokenHash := sha256.Sum256(token)
	cacheKey := string(dao.CookieDigest(key))
	if d.VerifyCacheTTL > 0 {
		d.verifyMu.Lock()
		cached, ok := d.verifyCache[cacheKey]
		d.verifyMu.Unlock()
		if ok && cached.tokenHash == tokenHash && now.Before(cached.ExpiresAt) {
			session.Username = cached.username
			return &session.Profile, nil
		}
	}
	current, err := d.fetchUserInfo(ctx, string(token))
	if err != nil {
		return nil, err
	}
	if current.Subject != session.Subject {
		return nil, model.ErrDemoSessionInvalid
	}
	session.Username = current.Username
	if d.VerifyCacheTTL > 0 {
		d.verifyMu.Lock()
		if d.verifyCache == nil {
			d.verifyCache = make(map[string]cachedVerification)
		}
		const maxVerifiedSessions = 1024
		if len(d.verifyCache) >= maxVerifiedSessions {
			for k, v := range d.verifyCache {
				if !now.Before(v.ExpiresAt) {
					delete(d.verifyCache, k)
				}
			}
		}
		if _, exists := d.verifyCache[cacheKey]; exists || len(d.verifyCache) < maxVerifiedSessions {
			d.verifyCache[cacheKey] = cachedVerification{tokenHash: tokenHash, username: current.Username, ExpiresAt: now.Add(d.VerifyCacheTTL)}
		}
		d.verifyMu.Unlock()
	}
	return &session.Profile, nil
}

func (d *Service) RemoveSession(ctx context.Context, key string) error {
	digest := dao.CookieDigest(key)
	d.verifyMu.Lock()
	delete(d.verifyCache, string(digest))
	d.verifyMu.Unlock()
	return d.Repository.DeleteSession(ctx, digest)
}
