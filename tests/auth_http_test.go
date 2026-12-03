package tests_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/nikonor/path/assembly"
	"github.com/nikonor/path/conf"
	"github.com/nikonor/path/domain"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/suite"
	"github.com/txix-open/isp-kit/dbx"
	"github.com/txix-open/isp-kit/http/httpcli"
	"github.com/txix-open/isp-kit/json"
	"github.com/txix-open/isp-kit/test"
	"github.com/txix-open/isp-kit/test/dbt"
	"github.com/txix-open/isp-kit/test/httpt"
)

const (
	testClientId   = "test-client"
	testValidCode  = "valid-code"
	testJwtSignKey = "test-signing-key"
)

type fakeOidcProvider struct {
	url     string
	key     *rsa.PrivateKey
	subject string
}

func newFakeOidcProvider(t *testing.T) *fakeOidcProvider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeOidcProvider{key: key, subject: "subject-1"}

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.url = srv.URL

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJsonResponse(t, w, map[string]any{
			"issuer":                                p.url,
			"authorization_endpoint":                p.url + "/authorize",
			"token_endpoint":                        p.url + "/token",
			"jwks_uri":                              p.url + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJsonResponse(t, w, map[string]any{
			"keys": []any{map[string]any{
				"kty": "RSA",
				"kid": "test-key",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   "AQAB",
			}},
		})
	})

	mux.HandleFunc("/token", p.tokenHandler(t))

	return p
}

func (p *fakeOidcProvider) tokenHandler(t *testing.T) http.HandlerFunc {
	t.Helper()

	return func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != testValidCode || r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJsonResponse(t, w, map[string]any{"error": "invalid_grant"})
			return
		}

		now := time.Now()
		idToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": p.url,
			"sub": p.subject,
			"aud": []string{testClientId},
			"iat": now.Unix(),
			"exp": now.Add(time.Hour).Unix(),
		})
		idToken.Header["kid"] = "test-key"
		signed, err := idToken.SignedString(p.key)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		writeJsonResponse(t, w, map[string]any{
			"access_token": "provider-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     signed,
		})
	}
}

func writeJsonResponse(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(value)
	if err != nil {
		t.Error(err)
	}
}

type authHttpSuite struct {
	suite.Suite

	db       *dbt.TestDb
	api      *httpcli.Client
	srv      *httptest.Server
	provider *fakeOidcProvider
}

func TestAuthHttp(t *testing.T) {
	t.Parallel()
	suite.Run(t, &authHttpSuite{})
}

func (s *authHttpSuite) SetupTest() {
	ispTest, _ := test.New(s.T())
	s.provider = newFakeOidcProvider(s.T())
	s.db = dbt.New(ispTest, dbx.WithMigrationRunner("../migrations", ispTest.Logger()))

	cfg := getRemoteConfig()
	cfg.Auth = conf.Auth{
		IssuerUrl:     s.provider.url,
		ClientId:      testClientId,
		ClientSecret:  "test-secret",
		RedirectUrl:   "http://localhost:9000/path/auth/callback",
		JwtSigningKey: testJwtSignKey,
		JwtTtlSec:     900,
	}

	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(cfg)
	s.Require().NoError(err)
	s.srv, s.api = httpt.TestServer(ispTest, locatorCfg.HttpHandler)
}

func (s *authHttpSuite) Test_Login_Redirect() {
	s.login()
}

func (s *authHttpSuite) Test_Callback_HappyPath() {
	state, cookie := s.login()
	token := s.callback(state, cookie)
	s.Require().NotEmpty(token.AccessToken)
	s.Require().Equal(900, token.ExpiresIn)

	s.Require().Equal(1, s.db.Must().Count("select count(*) from app_user"))

	user := struct {
		Id       string
		Provider string
		Subject  string
	}{}
	s.db.Must().SelectRow(&user, "select id, provider, subject from app_user")
	s.Require().Equal(s.provider.url, user.Provider)
	s.Require().Equal(s.provider.subject, user.Subject)

	me := domain.User{}
	err := s.api.Post("/path/auth/me").
		Header("Authorization", "Bearer "+token.AccessToken).
		JsonResponseBody(&me).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	s.Require().NoError(err)
	s.Require().Equal(user.Id, me.Id)
}

func (s *authHttpSuite) Test_Callback_RedirectToFrontend() {
	const frontendUrl = "http://localhost:5173/"

	ispTest, _ := test.New(s.T())
	cfg := getRemoteConfig()
	cfg.Auth = conf.Auth{
		IssuerUrl:     s.provider.url,
		ClientId:      testClientId,
		ClientSecret:  "test-secret",
		RedirectUrl:   frontendUrl + "path/auth/callback",
		FrontendUrl:   frontendUrl,
		JwtSigningKey: testJwtSignKey,
		JwtTtlSec:     900,
	}
	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(cfg)
	s.Require().NoError(err)
	srv, api := httpt.TestServer(ispTest, locatorCfg.HttpHandler)

	state, cookie := s.loginAt(srv.URL)

	callbackUrl := srv.URL + "/path/auth/callback?" + url.Values{
		"code":  {testValidCode},
		"state": {state},
	}.Encode()
	req, err := http.NewRequestWithContext(s.T().Context(), http.MethodGet, callbackUrl, nil)
	s.Require().NoError(err)
	req.AddCookie(cookie)
	cli := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	s.Require().NoError(err)
	defer resp.Body.Close()

	s.Require().Equal(http.StatusFound, resp.StatusCode)
	location, err := url.Parse(resp.Header.Get("Location"))
	s.Require().NoError(err)
	s.Require().Equal(frontendUrl, location.Scheme+"://"+location.Host+location.Path)

	fragment, err := url.ParseQuery(location.Fragment)
	s.Require().NoError(err)
	s.Require().Equal("900", fragment.Get("expires_in"))
	token := fragment.Get("access_token")
	s.Require().NotEmpty(token)

	me := domain.User{}
	err = api.Post("/path/auth/me").
		Header("Authorization", "Bearer "+token).
		JsonResponseBody(&me).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	s.Require().NoError(err)
	s.Require().NotEmpty(me.Id)
}

func (s *authHttpSuite) Test_Callback_RepeatLogin_SameUser() {
	state, cookie := s.login()
	first := s.callback(state, cookie)

	state, cookie = s.login()
	second := s.callback(state, cookie)

	s.Require().Equal(1, s.db.Must().Count("select count(*) from app_user"))

	me := func(token string) domain.User {
		user := domain.User{}
		err := s.api.Post("/path/auth/me").
			Header("Authorization", "Bearer "+token).
			JsonResponseBody(&user).
			StatusCodeToError().
			DoWithoutResponse(s.T().Context())
		s.Require().NoError(err)
		return user
	}
	s.Require().Equal(me(first.AccessToken), me(second.AccessToken))
}

func (s *authHttpSuite) Test_Callback_InvalidState() {
	_, cookie := s.login()

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": testValidCode, "state": "wrong-state"}).
		Cookie(cookie).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeInvalidState)
}

func (s *authHttpSuite) Test_Callback_NoStateCookie() {
	state, _ := s.login()

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": testValidCode, "state": state}).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeInvalidState)
}

func (s *authHttpSuite) Test_Callback_ProviderRejectsCode() {
	state, cookie := s.login()

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": "bad-code", "state": state}).
		Cookie(cookie).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeAuthFailed)
}

func (s *authHttpSuite) Test_Me_NoToken() {
	err := s.api.Post("/path/auth/me").
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusUnauthorized, domain.ErrCodeInvalidToken)
}

func (s *authHttpSuite) Test_Me_InvalidToken() {
	err := s.api.Post("/path/auth/me").
		Header("Authorization", "Bearer garbage").
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusUnauthorized, domain.ErrCodeInvalidToken)
}

func (s *authHttpSuite) login() (string, *http.Cookie) {
	return s.loginAt(s.srv.URL)
}

func (s *authHttpSuite) loginAt(baseURL string) (string, *http.Cookie) {
	cli := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(s.T().Context(), http.MethodGet, baseURL+"/path/auth/login", nil)
	s.Require().NoError(err)
	resp, err := cli.Do(req)
	s.Require().NoError(err)
	defer resp.Body.Close()

	s.Require().Equal(http.StatusFound, resp.StatusCode)
	location, err := url.Parse(resp.Header.Get("Location"))
	s.Require().NoError(err)
	s.Require().Equal(s.provider.url+"/authorize", location.Scheme+"://"+location.Host+location.Path)

	state := location.Query().Get("state")
	s.Require().NotEmpty(state)
	s.Require().Equal(testClientId, location.Query().Get("client_id"))
	s.Require().Equal("S256", location.Query().Get("code_challenge_method"))
	s.Require().NotEmpty(location.Query().Get("code_challenge"))

	var stateCookie *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "path_auth_state" {
			stateCookie = cookie
		}
	}
	s.Require().NotNil(stateCookie)
	s.Require().True(stateCookie.HttpOnly)
	s.Require().NotEmpty(stateCookie.Value)

	return state, stateCookie
}

func (s *authHttpSuite) callback(state string, cookie *http.Cookie) domain.Token {
	token := domain.Token{}
	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": testValidCode, "state": state}).
		Cookie(cookie).
		JsonResponseBody(&token).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	s.Require().NoError(err)
	return token
}

func TestAuthDisabled(t *testing.T) {
	t.Parallel()
	ispTest, require := test.New(t)
	db := dbt.New(ispTest, dbx.WithMigrationRunner("../migrations", ispTest.Logger()))

	locator := assembly.NewLocator(db, ispTest.Logger())
	locatorCfg, err := locator.Config(getRemoteConfig())
	require.NoError(err)
	_, api := httpt.TestServer(ispTest, locatorCfg.HttpHandler)

	err = api.Get("/path/auth/login").
		StatusCodeToError().
		DoWithoutResponse(t.Context())
	expectApiError(require, err, http.StatusInternalServerError, 900)
}
