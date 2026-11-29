package repository

import (
	"context"
	"sync"

	"github.com/nikonor/path/entity"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/txix-open/isp-kit/errors"
	"golang.org/x/oauth2"
)

type Oidc struct {
	issuerUrl    string
	clientId     string
	clientSecret string
	redirectUrl  string

	mu       sync.Mutex
	oauthCfg *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func NewOidc(issuerUrl string, clientId string, clientSecret string, redirectUrl string) *Oidc {
	return &Oidc{
		issuerUrl:    issuerUrl,
		clientId:     clientId,
		clientSecret: clientSecret,
		redirectUrl:  redirectUrl,
	}
}

func (r *Oidc) ProviderName() string {
	return r.issuerUrl
}

func (r *Oidc) AuthCodeUrl(ctx context.Context, state string, codeChallenge string) (string, error) {
	cfg, _, err := r.ensureProvider(ctx)
	if err != nil {
		return "", err
	}

	return cfg.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	), nil
}

func (r *Oidc) Exchange(ctx context.Context, code string, codeVerifier string) (string, error) {
	cfg, verifier, err := r.ensureProvider(ctx)
	if err != nil {
		return "", err
	}

	token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return "", errors.WithMessage(err, "exchange code")
	}

	rawIdToken, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("no id_token in provider response")
	}

	idToken, err := verifier.Verify(ctx, rawIdToken)
	if err != nil {
		return "", errors.WithMessage(err, "verify id token")
	}

	return idToken.Subject, nil
}

// discovery выполняется лениво, чтобы модуль стартовал и без настроенного провайдера
func (r *Oidc) ensureProvider(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.oauthCfg != nil {
		return r.oauthCfg, r.verifier, nil
	}

	if r.issuerUrl == "" {
		return nil, nil, entity.ErrAuthDisabled
	}

	provider, err := oidc.NewProvider(ctx, r.issuerUrl)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "oidc discovery")
	}

	r.oauthCfg = &oauth2.Config{
		ClientID:     r.clientId,
		ClientSecret: r.clientSecret,
		RedirectURL:  r.redirectUrl,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID},
	}
	r.verifier = provider.Verifier(&oidc.Config{ClientID: r.clientId})

	return r.oauthCfg, r.verifier, nil
}
