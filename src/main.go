package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/controller"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/dao"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/service"
)

const demoHost = "rp.localhost"

func main() {
	path := os.Getenv("OIDC_DEMO_CONFIG_FILE")
	if path == "" {
		path = ".env"
	}
	values, err := readDemoConfigFile(path)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := loadDemoConfig(flag.CommandLine, os.Args[1:], func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := httpsOrigin(cfg.Issuer); err != nil {
		log.Fatal("请设置 OIDC_DEMO_ISSUER 为无路径和尾斜杠的 HTTPS 地址")
	}
	if cfg.ClientID == "" {
		log.Fatal("请设置 OIDC_DEMO_CLIENT_ID")
	}
	secret, err := decodeDemoConfigBytes("OIDC_DEMO_CLIENT_SECRET_B64", cfg.ClientSecretB64)
	if err != nil {
		log.Fatal(err)
	}
	clientSecret := strings.TrimRight(string(secret), "\r\n")
	if clientSecret == "" {
		log.Fatal("OIDC_DEMO_CLIENT_SECRET_B64 解码后必须包含 Client Secret")
	}

	host := fmt.Sprintf("%s:%d", demoHost, cfg.Port)
	baseURL := "https://" + host
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	if (cfg.Listen == "") != (cfg.PublicURL == "") {
		log.Fatal("OIDC_DEMO_LISTEN_ADDR 和 OIDC_DEMO_PUBLIC_URL 须一起设置")
	}
	var tlsConfig *tls.Config
	if cfg.Listen == "" {
		certificate, err := cfg.localTLSCertificate()
		if err != nil {
			log.Fatal(err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	}
	if cfg.PublicURL != "" {
		u, err := httpsOrigin(cfg.PublicURL)
		if err != nil {
			log.Fatal("OIDC_DEMO_PUBLIC_URL 必须是无路径和尾斜杠的 HTTPS 地址")
		}
		host, baseURL, addr = u.Host, cfg.PublicURL, cfg.Listen
	}
	ctx := context.Background()
	db, err := dao.OpenDatabase(ctx, cfg.DBPath)
	if err != nil {
		log.Fatalf("打开 Demo 数据库失败：%v", err)
	}
	defer db.Close()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	app, err := service.Discover(ctx, client, db, cfg.Issuer, cfg.ClientID, clientSecret, baseURL+"/callback")
	if err != nil {
		log.Fatal(err)
	}

	app.VerifyCacheTTL = 15 * time.Second
	server := &http.Server{
		Addr:              addr,
		Handler:           controller.New(app, host, cfg.Terms, cfg.PublicAccount),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		log.Printf("打开 %s，登记的回调地址为 %s/callback", baseURL, baseURL)
		var serveErr error
		if cfg.Listen == "" {
			serveErr = server.ListenAndServeTLS("", "")
		} else {
			serveErr = server.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()
	select {
	case err := <-errCh:
		if err != nil {
			log.Printf("Demo 服务异常退出：%v", err)
			_ = db.Close()
			os.Exit(1)
		}
	case <-sigCtx.Done():
		log.Print("收到退出信号，开始优雅停机")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutCtx); err != nil {
			log.Printf("Demo 优雅停机失败：%v", err)
		}
	}
}

func httpsOrigin(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || strings.ContainsAny(address, "?#") {
		return nil, errors.New("无效的 HTTPS 源")
	}
	return u, nil
}
