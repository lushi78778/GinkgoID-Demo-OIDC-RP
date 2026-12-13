package controller

import (
	"bytes"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/docs"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
)

var termsPage = template.Must(template.ParseFS(pageFS, "templates/terms.html"))

func (d *demo) terms(w http.ResponseWriter, _ *http.Request) {
	info := d.termsInfo
	// 保留既有部署的自定义版本和显式草稿标记。
	if info.Version == "" || info.Version == "auto" {
		info.Version = docs.TermsRevision
	}
	var revision string
	if date, err := time.Parse(time.DateOnly, info.Version); err == nil {
		revision = info.Version
		info.Version = date.Format("v20060102")
	}
	var page bytes.Buffer
	if err := termsPage.Execute(&page, struct {
		model.TermsInfo
		Body     template.HTML
		Revision string
	}{info, docs.TermsBody(), revision}); err != nil {
		log.Printf("渲染 Demo 协议: %v", err)
		http.Error(w, "协议暂时无法读取", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}
