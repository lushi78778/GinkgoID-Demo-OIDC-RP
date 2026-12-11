package main

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// demoConfig 集中管理接入信息、监听和公开说明。命令行选项沿用旧名称。
type demoPublicAccount struct {
	Username string
	Password string
}

type demoConfig struct {
	Issuer, ClientID          string
	PublicURL, Listen, DBPath string
	ClientSecretB64           string
	TLSCertB64, TLSKeyB64     string
	Port                      int
	Terms                     demoTermsInfo
	PublicAccount             demoPublicAccount
}

func readDemoConfigFile(path string) (map[string]string, error) {
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("配置 %q 必须是普通文件", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 Demo 配置文件: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("检查 Demo 配置文件: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o037 != 0 {
		return nil, fmt.Errorf("配置 %q 必须是普通文件，且其他用户不得访问，组权限最多只读", path)
	}
	values, err := godotenv.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("配置 %q 格式无效", path)
	}
	return values, nil
}

func loadDemoConfig(flags *flag.FlagSet, args []string, lookup func(string) (string, bool)) (demoConfig, error) {
	env := func(key, fallback string) string {
		if value, ok := lookup(key); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
		return fallback
	}
	var cfg demoConfig
	var port string
	flags.StringVar(&cfg.Issuer, "issuer", env("OIDC_DEMO_ISSUER", ""), "GinkgoID 的 HTTPS issuer")
	flags.StringVar(&cfg.ClientID, "client-id", env("OIDC_DEMO_CLIENT_ID", ""), "GinkgoID 生成的 Client ID")
	cfg.ClientSecretB64 = env("OIDC_DEMO_CLIENT_SECRET_B64", "")
	cfg.TLSCertB64 = env("OIDC_DEMO_TLS_CERT_B64", "")
	cfg.TLSKeyB64 = env("OIDC_DEMO_TLS_KEY_B64", "")
	flags.StringVar(&port, "port", env("OIDC_DEMO_TLS_PORT", "8443"), "本机 HTTPS 端口")
	flags.StringVar(&cfg.PublicURL, "public-url", env("OIDC_DEMO_PUBLIC_URL", ""), "反向代理的公网 HTTPS 地址")
	flags.StringVar(&cfg.Listen, "listen", env("OIDC_DEMO_LISTEN_ADDR", ""), "反向代理后的 HTTP 监听地址")
	flags.StringVar(&cfg.DBPath, "db", env("OIDC_DEMO_DB_PATH", "data/demo.db"), "SQLite 数据库文件")
	if err := flags.Parse(args); err != nil {
		return demoConfig{}, err
	}

	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return demoConfig{}, errors.New("本机 HTTPS 端口必须是 1 至 65535 的整数")
	}
	cfg.Port = parsedPort
	cfg.Terms = demoTermsInfo{
		Operator:     env("OIDC_DEMO_OPERATOR", ""),
		Contact:      env("OIDC_DEMO_CONTACT_EMAIL", ""),
		Version:      env("OIDC_DEMO_TERMS_VERSION", "local-draft"),
		Distribution: env("OIDC_DEMO_PRIVACY_DISTRIBUTION", ""),
	}
	cfg.PublicAccount = demoPublicAccount{
		Username: env("OIDC_DEMO_PUBLIC_USERNAME", ""),
		Password: env("OIDC_DEMO_PUBLIC_PASSWORD", ""),
	}
	if (cfg.PublicAccount.Username == "") != (cfg.PublicAccount.Password == "") {
		return demoConfig{}, errors.New("演示账号和公开密码须一起设置")
	}
	return cfg, nil
}

func decodeDemoConfigBytes(name, encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("%s 必须为非空的标准 Base64", name)
	}
	return data, nil
}

func (cfg demoConfig) localTLSCertificate() (tls.Certificate, error) {
	cert, err := decodeDemoConfigBytes("OIDC_DEMO_TLS_CERT_B64", cfg.TLSCertB64)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := decodeDemoConfigBytes("OIDC_DEMO_TLS_KEY_B64", cfg.TLSKeyB64)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("Demo 本机 HTTPS 证书或私钥格式无效，或两者不匹配")
	}
	return pair, nil
}
