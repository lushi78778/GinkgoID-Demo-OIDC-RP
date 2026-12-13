// 命令 generate 从协议 Markdown 生成正文，标题和运营信息由页面模板提供。
package main

import (
	"bytes"
	"log"
	"os"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

func main() {
	source, err := os.ReadFile("RP-Demo-服务协议.md")
	if err != nil {
		log.Fatal(err)
	}
	body, err := render(source)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("terms.html", body, 0644); err != nil {
		log.Fatal(err)
	}
}

// 保留 Goldmark 默认的原生 HTML 和危险链接过滤规则。
func render(termsMarkdown []byte) ([]byte, error) {
	_, body, _ := bytes.Cut(termsMarkdown, []byte("\n"))
	var rendered bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.Table), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	if err := markdown.Convert(body, &rendered); err != nil {
		return nil, err
	}
	return rendered.Bytes(), nil
}
