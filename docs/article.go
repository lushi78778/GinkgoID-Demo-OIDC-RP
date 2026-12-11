// Package docs 提供 Demo 本站服务协议正文。
package docs

import (
	"bytes"
	_ "embed"
	"html/template"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

//go:embed RP-Demo-服务协议.md
var termsMarkdown []byte

// RenderTerms 渲染服务协议正文，页面模板负责标题和部署信息。
func RenderTerms() (template.HTML, error) {
	_, body, _ := bytes.Cut(termsMarkdown, []byte("\n"))
	var rendered bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.Table), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	if err := markdown.Convert(body, &rendered); err != nil {
		return "", err
	}
	// Goldmark 默认阻止原生 HTML 和危险 URL。
	return template.HTML(rendered.String()), nil
}
