// Package oidc 只声明 RP 消费的远端字段，与 OP 独立构建。
package oidc

type Endpoints struct {
	UserInfo string `json:"userinfo_endpoint"`
	JWKS     string `json:"jwks_uri"`
}
type AuthClaims struct {
	AuthTime int64 `json:"auth_time"`
}
type UserInfo struct {
	Subject  string `json:"sub"`
	Username string `json:"preferred_username"`
}
