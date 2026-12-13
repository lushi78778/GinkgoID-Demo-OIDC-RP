package dao

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
)

func TestLoginAndRenewalFlowCapacity(t *testing.T) {
	ctx := context.Background()
	db, err := OpenDatabase(ctx, filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := &Repository{DB: db}
	now := time.Unix(1700000000, 0)
	flow := model.LoginFlow{State: "state", Nonce: "nonce", Verifier: "verifier"}
	for i := 0; i < LoginFlowLimit+1; i++ {
		flow.ExpiresAt = now.Add(15*time.Second + time.Duration(i)*time.Second)
		if err := d.SaveFlow(ctx, fmt.Sprint(i), "", flow, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.ConsumeFlow(ctx, "0", "state", now); err == nil {
		t.Fatal("普通登录满额时应淘汰最早的待办")
	}
	for i := 0; i < RenewalFlowLimit; i++ {
		flow.RenewalSession = CookieDigest(fmt.Sprintf("session-%d", i))
		flow.ExpiresAt = now.Add(15*time.Second + time.Duration(i)*time.Second)
		if err := d.SaveFlow(ctx, fmt.Sprintf("renew-%d", i), "", flow, now); err != nil {
			t.Fatalf("普通登录待办占满时，已登录会话仍应能续期: %v", err)
		}
	}
	flow.RenewalSession = CookieDigest("next-session")
	var limit *FlowLimitError
	if err := d.SaveFlow(ctx, "next", "", flow, now); !errors.As(err, &limit) || limit.RetryAfterSeconds != 15 {
		t.Fatalf("预期待 15 秒，实际错误为 %v", err)
	}
	if err := d.SaveFlow(ctx, "next", "", flow, now.Add(15*time.Second)); err != nil {
		t.Fatalf("最早流程过期后应恢复登录容量: %v", err)
	}
}
