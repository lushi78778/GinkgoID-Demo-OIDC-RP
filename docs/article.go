// Package docs 提供 Demo 本站服务协议正文。
package docs

import (
	_ "embed"
	"html/template"
)

// TermsRevision 只随协议正文修订更新，重新构建或重启不会改变版本。
const TermsRevision = "2026-12-13"

//go:generate go run ./generate

// 仅信任由仓库内 Markdown 生成的正文。部署配置仍由 html/template 转义。
//
//go:embed terms.html
var terms string

func TermsBody() template.HTML { return template.HTML(terms) }
