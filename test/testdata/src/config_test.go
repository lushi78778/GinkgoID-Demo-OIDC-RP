package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoTLSCertificateFromConfig(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	fixture := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(fixture.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := demoConfig{
		TLSCertB64: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate[0]})),
		TLSKeyB64:  base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
	}
	if cert, err := cfg.localTLSCertificate(); err != nil || len(cert.Certificate) != 1 {
		t.Fatalf("配置中的 PEM 证书和私钥应可加载: %v", err)
	}
	cfg.TLSKeyB64 = cfg.TLSCertB64
	if _, err := cfg.localTLSCertificate(); err == nil {
		t.Fatal("证书内容不能作为私钥")
	}
}

func TestDemoReadsPrivateProjectConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	const fixture = "fixture-$client#secret"
	content := "OIDC_DEMO_CLIENT_ID=fixture-client\nOIDC_DEMO_CLIENT_SECRET_B64=" +
		base64.StdEncoding.EncodeToString([]byte(fixture)) + "\nOIDC_DEMO_PUBLIC_USERNAME=fixture-user\nOIDC_DEMO_PUBLIC_PASSWORD='demo-$literal#value'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := readDemoConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadDemoConfig(flag.NewFlagSet("demo", flag.ContinueOnError), nil, func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := decodeDemoConfigBytes("OIDC_DEMO_CLIENT_SECRET_B64", cfg.ClientSecretB64)
	if err != nil || string(secret) != fixture || cfg.ClientID != "fixture-client" || cfg.PublicAccount.Password != "demo-$literal#value" {
		t.Fatal("Demo 未从一份配置读到正确字段")
	}
	if err := os.WriteFile(path, []byte("INVALID_"+fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDemoConfigFile(path); err == nil || strings.Contains(err.Error(), fixture) {
		t.Fatal("配置格式错误不能输出文件内容")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readDemoConfigFile(path); err == nil || !strings.Contains(err.Error(), "其他用户不得访问") {
		t.Fatalf("应拒绝其他用户可读的配置: %v", err)
	}
}

func TestDemoRejectsInvalidPort(t *testing.T) {
	for _, port := range []string{"invalid", "0", "65536"} {
		if _, err := loadDemoConfig(flag.NewFlagSet("demo", flag.ContinueOnError), []string{"-port", port}, func(string) (string, bool) { return "", false }); err == nil {
			t.Fatalf("应拒绝无效端口 %q", port)
		}
	}
}
