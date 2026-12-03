//nolint:testpackage // white-box: доступ к неэкспортируемому хранилищу кодов
package mockoidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestExchange_HappyPath(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)
	ctx := oidc.ClientContext(t.Context(), p.HttpClient())

	provider, err := oidc.NewProvider(ctx, p.IssuerUrl())
	require.NoError(t, err)
	verifier := provider.Verifier(&oidc.Config{ClientID: testClientId})

	cfg := oauth2.Config{
		ClientID:     testClientId,
		ClientSecret: "test-secret",
		Endpoint:     provider.Endpoint(),
		RedirectURL:  "http://localhost:9000/path/auth/callback",
	}
	v := oauth2.GenerateVerifier()
	code := p.codes.issue(oauth2.S256ChallengeFromVerifier(v))

	token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
	require.NoError(t, err)
	require.Equal(t, "Bearer", token.Type())

	rawIdToken, ok := token.Extra("id_token").(string)
	require.True(t, ok)
	idToken, err := verifier.Verify(ctx, rawIdToken)
	require.NoError(t, err)
	require.Equal(t, subject, idToken.Subject)
}

func TestExchange_InvalidGrant(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)
	ctx := oidc.ClientContext(t.Context(), p.HttpClient())
	provider, err := oidc.NewProvider(ctx, p.IssuerUrl())
	require.NoError(t, err)

	cfg := oauth2.Config{
		ClientID:     testClientId,
		ClientSecret: "test-secret",
		Endpoint:     provider.Endpoint(),
		RedirectURL:  "http://localhost:9000/path/auth/callback",
	}
	v := oauth2.GenerateVerifier()
	challenge := oauth2.S256ChallengeFromVerifier(v)

	expectRetrieveError := func(t *testing.T, err error, expectedCode string) {
		t.Helper()
		require.Error(t, err)
		var retrieveErr *oauth2.RetrieveError
		require.ErrorAs(t, err, &retrieveErr)
		require.Equal(t, expectedCode, retrieveErr.ErrorCode)
		require.Equal(t, http.StatusBadRequest, retrieveErr.Response.StatusCode)
	}

	t.Run("unknown code", func(t *testing.T) {
		t.Parallel()
		_, err := cfg.Exchange(ctx, "unknown", oauth2.VerifierOption(v))
		expectRetrieveError(t, err, "invalid_grant")
	})

	t.Run("reused code", func(t *testing.T) {
		t.Parallel()
		code := p.codes.issue(challenge)
		_, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
		require.NoError(t, err)
		_, err = cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
		expectRetrieveError(t, err, "invalid_grant")
	})

	t.Run("wrong verifier", func(t *testing.T) {
		t.Parallel()
		code := p.codes.issue(challenge)
		_, err := cfg.Exchange(ctx, code, oauth2.VerifierOption("wrong-verifier"))
		expectRetrieveError(t, err, "invalid_grant")
	})

	t.Run("expired code", func(t *testing.T) {
		t.Parallel()
		code := p.codes.issue(challenge)
		p.codes.mu.Lock()
		entry := p.codes.codes[code]
		entry.expiresAt = time.Now().Add(-time.Second)
		p.codes.codes[code] = entry
		p.codes.mu.Unlock()

		_, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
		expectRetrieveError(t, err, "invalid_grant")
	})

	t.Run("wrong grant type", func(t *testing.T) {
		t.Parallel()
		code := p.codes.issue(challenge)
		_, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(v),
			oauth2.SetAuthURLParam("grant_type", "client_credentials"))
		expectRetrieveError(t, err, "invalid_request")
	})
}

func TestToken_WrongMethod(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)

	resp := httpGet(t, p.HttpClient(), issuerUrl+"/token")
	defer resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}
