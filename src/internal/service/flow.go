package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
	"golang.org/x/oauth2"
)

const (
	FlowTTL    = 5 * time.Minute
	SessionTTL = 8 * time.Hour
)

var ErrFlowUnavailable = errors.New("登录流程无效或过期")

type FlowLimitError = dao.FlowLimitError

// StartFlow 在跳转前保存一次性凭据。续期流程绑定原会话，单独占用续期配额。
func (d *Service) StartFlow(ctx context.Context, oldKey string, renewal *string, now time.Time) (key, location string, err error) {
	key = rand.Text()
	flow := model.LoginFlow{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), ExpiresAt: now.Add(FlowTTL)}
	options := []oauth2.AuthCodeOption{oidc.Nonce(flow.Nonce), oauth2.S256ChallengeOption(flow.Verifier)}
	if renewal != nil {
		flow.RenewalSession = dao.CookieDigest(*renewal)
		options = append(options, oauth2.SetAuthURLParam("prompt", "none"))
	}
	if err := d.Repository.SaveFlow(ctx, key, oldKey, flow, now); err != nil {
		return "", "", err
	}
	return key, d.OAuth.AuthCodeURL(flow.State, options...), nil
}

// ConsumeFlow 即使收到拒绝授权的回调也要消费流程，防止重复处理。
func (d *Service) ConsumeFlow(ctx context.Context, key, state string, now time.Time) (model.LoginFlow, error) {
	flow, err := d.Repository.ConsumeFlow(ctx, key, state, now)
	if errors.Is(err, sql.ErrNoRows) {
		return flow, ErrFlowUnavailable
	}
	return flow, err
}

func MatchesRenewal(flow model.LoginFlow, key string) bool {
	return bytes.Equal(flow.RenewalSession, dao.CookieDigest(key))
}

// EstablishSession 续期仅更新原会话。首次登录在事务中替换旧会话，提交后才允许写 Cookie。
func (d *Service) EstablishSession(ctx context.Context, oldKey string, user model.AuthenticatedUser, renewing bool, now time.Time) (string, error) {
	if renewing {
		return "", d.Repository.RenewSession(ctx, oldKey, user, now)
	}
	key := rand.Text()
	if err := d.Repository.SaveSession(ctx, key, oldKey, user, now.Add(SessionTTL)); err != nil {
		return "", err
	}
	return key, nil
}
