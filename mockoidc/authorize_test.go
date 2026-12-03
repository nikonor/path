//nolint:testpackage // white-box: доступ к неэкспортируемому хранилищу кодов
package mockoidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func authorizeRequest(t *testing.T, query url.Values) *http.Request {
	t.Helper()
	return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/path/mock-oidc/authorize?"+query.Encode(), nil)
}

func validAuthorizeQuery() url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientId},
		"redirect_uri":          {"http://localhost:9000/path/auth/callback"},
		"state":                 {"state-1"},
		"code_challenge":        {"challenge"},
		"code_challenge_method": {"S256"},
	}
}

func TestAuthorize_HappyPath(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)
	verifier := oauth2.GenerateVerifier()
	query := validAuthorizeQuery()
	query.Set("code_challenge", oauth2.S256ChallengeFromVerifier(verifier))

	rec := httptest.NewRecorder()
	p.AuthorizeHandler().ServeHTTP(rec, authorizeRequest(t, query))

	require.Equal(t, http.StatusFound, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "http://localhost:9000/path/auth/callback",
		location.Scheme+"://"+location.Host+location.Path)
	require.Equal(t, "state-1", location.Query().Get("state"))
	code := location.Query().Get("code")
	require.NotEmpty(t, code)

	err = p.codes.consume(code, verifier)
	require.NoError(t, err)
}

func TestAuthorize_InvalidParams(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)

	cases := []struct {
		name   string
		mutate func(q url.Values)
	}{
		{"missing response_type", func(q url.Values) { q.Del("response_type") }},
		{"missing client_id", func(q url.Values) { q.Del("client_id") }},
		{"missing redirect_uri", func(q url.Values) { q.Del("redirect_uri") }},
		{"missing state", func(q url.Values) { q.Del("state") }},
		{"missing code_challenge", func(q url.Values) { q.Del("code_challenge") }},
		{"missing code_challenge_method", func(q url.Values) { q.Del("code_challenge_method") }},
		{"wrong response_type", func(q url.Values) { q.Set("response_type", "token") }},
		{"plain challenge method", func(q url.Values) { q.Set("code_challenge_method", "plain") }},
		{"bad redirect_uri", func(q url.Values) { q.Set("redirect_uri", "://bad") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			query := validAuthorizeQuery()
			tc.mutate(query)
			rec := httptest.NewRecorder()
			p.AuthorizeHandler().ServeHTTP(rec, authorizeRequest(t, query))
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Empty(t, rec.Header().Get("Location"))
		})
	}
}
