package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	api "github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/api/oidc"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
	"golang.org/x/oauth2"
)

type Service struct {
	Repository dao.Repository

	Verifier *oidc.IDTokenVerifier
	client   *http.Client
	OAuth    oauth2.Config

	Issuer      string
	Origin      string
	userInfoURL string

	VerifyCacheTTL time.Duration
	verifyMu       sync.Mutex
	verifyCache    map[string]cachedVerification
}

func Discover(ctx context.Context, client *http.Client, db *sql.DB, issuer, clientID, clientSecret, redirectURI string) (*Service, error) {
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, fmt.Errorf("读取 OIDC Discovery 失败：%w", err)
	}
	endpoint := provider.Endpoint()
	var metadata api.Endpoints
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("读取 OIDC 端点失败：%w", err)
	}
	// GinkgoID 在 issuer 的 HTTPS 源内提供所有 OIDC 端点。
	for _, address := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.UserInfo, metadata.JWKS} {
		endpointURL, err := url.Parse(address)
		if err != nil || strings.Contains(address, "#") || endpointURL.User != nil || endpointURL.Path == "" ||
			endpointURL.Scheme+"://"+endpointURL.Host != issuer {
			return nil, errors.New("Discovery 中的 OIDC 端点必须与 issuer 同源")
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	key := sha256.Sum256([]byte("GinkgoID Demo UserInfo\x00" + clientSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	tokenCipher, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	callbackURL, err := url.Parse(redirectURI)
	if err != nil {
		return nil, err
	}
	return &Service{
		Verifier: provider.Verifier(&oidc.Config{
			ClientID:             clientID,
			SupportedSigningAlgs: []string{oidc.RS256},
		}),
		client: client,
		OAuth: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURI,
			Endpoint:     endpoint,
			Scopes:       []string{oidc.ScopeOpenID, oidc.ScopeProfile},
		},
		Repository:  dao.Repository{DB: db, TokenCipher: tokenCipher},
		Issuer:      issuer,
		Origin:      callbackURL.Scheme + "://" + callbackURL.Host,
		userInfoURL: metadata.UserInfo,
	}, nil
}

func (d *Service) UserProfile(ctx context.Context, code string, flow model.LoginFlow) (*model.AuthenticatedUser, error) {
	ctx = oidc.ClientContext(ctx, d.client)
	token, err := d.OAuth.Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil || token == nil || !token.Valid() || token.Expiry.IsZero() {
		return nil, errors.New("授权码交换失败，请检查客户端凭据和回调地址")
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	identity, err := d.Verifier.Verify(ctx, rawIDToken)
	if err != nil || identity.Subject == "" || identity.Nonce != flow.Nonce {
		return nil, errors.New("ID Token 验证失败")
	}
	now := time.Now()
	if identity.IssuedAt.IsZero() || identity.IssuedAt.After(now.Add(2*time.Minute)) || identity.IssuedAt.Before(now.Add(-time.Hour)) {
		return nil, errors.New("ID Token 签发时间无效")
	}
	if identity.AccessTokenHash != "" && identity.VerifyAccessToken(token.AccessToken) != nil {
		return nil, errors.New("Access Token 与 ID Token 不匹配")
	}
	info, err := d.fetchUserInfo(ctx, token.AccessToken)
	if err != nil || info.Subject != identity.Subject {
		return nil, errors.New("UserInfo 读取失败或账号标识不匹配")
	}
	var identityClaims api.AuthClaims
	if identity.Claims(&identityClaims) != nil {
		return nil, errors.New("读取用户信息失败")
	}
	return &model.AuthenticatedUser{
		Profile:     model.Profile{Username: info.Username, Subject: identity.Subject, Issuer: identity.Issuer, AuthTimestamp: identityClaims.AuthTime},
		AccessToken: token.AccessToken, TokenExpiry: token.Expiry,
	}, nil
}

func (d *Service) fetchUserInfo(ctx context.Context, accessToken string) (api.UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.userInfoURL, nil)
	if err != nil {
		return api.UserInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := d.client.Do(req)
	if err != nil {
		return api.UserInfo{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return api.UserInfo{}, model.ErrDemoSessionInvalid
	case http.StatusOK:
	default:
		return api.UserInfo{}, errors.New("身份服务暂时无法核验访问权限")
	}
	var current api.UserInfo
	// 多读一个字节以区分恰好达到限制和响应被截断，拒绝尾随的第二个 JSON 值。
	const limit = 16 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit || json.Unmarshal(body, &current) != nil || current.Subject == "" {
		return api.UserInfo{}, errors.New("UserInfo 响应格式无效")
	}
	return current, nil
}
