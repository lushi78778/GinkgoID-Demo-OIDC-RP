package main

import (
	"bytes"
	"os"
	"testing"
)

func TestTermsCurrent(t *testing.T) {
	source, err := os.ReadFile("../RP-Demo-服务协议.md")
	if err != nil {
		t.Fatal(err)
	}
	want, err := render(source)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../terms.html")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("请在仓库根目录执行 go generate ./docs 并同步提交 docs/terms.html")
	}
}

func TestTermsFiltering(t *testing.T) {
	body, err := render([]byte("# 标题\n\n[链接](https://example.org/) & [危险](javascript:bad)\n\n<script>bad()</script>"))
	if err != nil || bytes.Contains(body, []byte("<script")) || bytes.Contains(body, []byte("javascript:")) || !bytes.Contains(body, []byte(`href="https://example.org/"`)) || !bytes.Contains(body, []byte("&amp;")) {
		t.Fatalf("正文过滤异常 %s %v", body, err)
	}
}
