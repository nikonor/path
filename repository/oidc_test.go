package repository_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/nikonor/path/entity"
	"github.com/nikonor/path/mockoidc"
	"github.com/nikonor/path/repository"

	"github.com/stretchr/testify/require"
	"github.com/txix-open/isp-kit/test"
	"golang.org/x/oauth2"
)

func TestOidc_WithHttpClient_FullChain(t *testing.T) {
	t.Parallel()
	ispTest, _ := test.New(t)
	p, err := mockoidc.New(ispTest.Logger(), "http://localhost:9000/path/mock-oidc/authorize", "test-client")
	require.NoError(t, err)

	repo := repository.NewOidc(p.IssuerUrl(), "test-client", "test-secret",
		"http://localhost:9000/path/auth/callback", repository.WithHttpClient(p.HttpClient()))

	verifier := oauth2.GenerateVerifier()
	authUrl, err := repo.AuthCodeUrl(t.Context(), "state-1", oauth2.S256ChallengeFromVerifier(verifier))
	require.NoError(t, err)

	parsed, err := url.Parse(authUrl)
	require.NoError(t, err)
	require.Equal(t, "/path/mock-oidc/authorize", parsed.Path)

	rec := httptest.NewRecorder()
	p.AuthorizeHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, authUrl, nil))
	require.Equal(t, http.StatusFound, rec.Code)

	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	code := location.Query().Get("code")
	require.NotEmpty(t, code)

	subject, err := repo.Exchange(t.Context(), code, verifier)
	require.NoError(t, err)
	require.Equal(t, "mock-user", subject)
}

func TestOidc_EmptyIssuer_Disabled(t *testing.T) {
	t.Parallel()
	repo := repository.NewOidc("", "c", "s", "r")

	_, err := repo.AuthCodeUrl(t.Context(), "state", "challenge")
	require.ErrorIs(t, err, entity.ErrAuthDisabled)
}
