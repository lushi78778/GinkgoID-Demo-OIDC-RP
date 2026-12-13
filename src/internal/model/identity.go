package model

import (
	"errors"
	"time"
)

type LoginFlow struct {
	State          string
	Nonce          string
	Verifier       string
	ExpiresAt      time.Time
	RenewalSession []byte
}

type Profile struct {
	Username        string
	Subject         string
	Issuer          string
	AuthTime        string
	AuthTimeRFC3339 string
	AuthTimestamp   int64
}

type AuthenticatedUser struct {
	Profile
	AccessToken string
	TokenExpiry time.Time
}

type DemoSession struct {
	Profile
	TokenExpiresAt int64
}

var ErrDemoSessionInvalid = errors.New("Demo 会话已失效")
