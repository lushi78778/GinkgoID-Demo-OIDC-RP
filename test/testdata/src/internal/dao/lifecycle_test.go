package dao

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
)

func TestMigrationBoundary(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "upgrade.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.Exec(schema + `
 INSERT INTO users VALUES ('issuer','001','old');
 INSERT INTO sessions VALUES (X'01','issuer','001',1,9999999999);
 INSERT INTO login_flows VALUES (X'02','state','nonce','verifier',9999999999);`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		db, err := OpenDatabase(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		var users, sessions, flows, version int
		err = db.QueryRow("SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM sessions),(SELECT count(*) FROM login_flows),user_version FROM pragma_user_version").Scan(&users, &sessions, &flows, &version)
		if err != nil || users != 1 || sessions != 0 || flows != 1 || version != 1 {
			t.Fatalf("迁移结果 %d %d %d %d %v", users, sessions, flows, version, err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("PRAGMA user_version=2"); err != nil {
		t.Fatal(err)
	}
	if unexpected, err := OpenDatabase(ctx, path); err == nil {
		unexpected.Close()
		t.Fatal("不得写入未来版本")
	}
}

func TestConcurrentSessionLifecycle(t *testing.T) {
	ctx := t.Context()
	db, err := OpenDatabase(ctx, filepath.Join(t.TempDir(), "demo.db"))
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
	d := Repository{DB: db, TokenCipher: aead}
	now := time.Now()
	expires := now.Add(time.Hour)
	user := model.AuthenticatedUser{Profile: model.Profile{Issuer: "issuer", Subject: "001", Username: "old"}, AccessToken: "fixture", TokenExpiry: expires}
	for _, key := range []string{"old", "occupied"} {
		if err := d.SaveSession(ctx, key, "", user, expires); err != nil {
			t.Fatal(err)
		}
	}
	user.Username = "new"
	// 在插入新会话时触发唯一键冲突，之前的用户名更新和旧会话删除必须一起回滚。
	if err := d.SaveSession(ctx, "occupied", "old", user, expires); err == nil {
		t.Fatal("应发生主键冲突")
	}
	if s, _, err := d.LoadSession(ctx, "old", now); err != nil || s.Username != "old" {
		t.Fatal("替换失败必须保留原会话和用户名")
	}
	if err := d.SaveFlow(ctx, "flow", "", model.LoginFlow{State: "state", ExpiresAt: expires, RenewalSession: CookieDigest("old")}, now); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 8)
	for range cap(results) {
		go func() { _, err := d.ConsumeFlow(ctx, "flow", "state", now); results <- err }()
	}
	successes := 0
	for range cap(results) {
		if err := <-results; err == nil {
			successes++
		} else if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("续期流程被消费 %d 次", successes)
	}
	go func() { results <- d.RenewSession(ctx, "old", user, now) }()
	if err := d.DeleteSession(ctx, CookieDigest("old")); err != nil {
		t.Fatal(err)
	}
	if err := <-results; err != nil && !errors.Is(err, model.ErrDemoSessionInvalid) {
		t.Fatal(err)
	}
	if _, _, err := d.LoadSession(ctx, "old", now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("并发续期不能恢复已退出会话")
	}
}
