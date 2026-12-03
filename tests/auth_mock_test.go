package tests_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/nikonor/path/assembly"
	"github.com/nikonor/path/conf"
	"github.com/nikonor/path/domain"

	"github.com/stretchr/testify/suite"
	"github.com/txix-open/isp-kit/dbx"
	"github.com/txix-open/isp-kit/http/httpcli"
	"github.com/txix-open/isp-kit/test"
	"github.com/txix-open/isp-kit/test/dbt"
	"github.com/txix-open/isp-kit/test/httpt"
)

const mockRedirectUrl = "http://localhost:9000/path/auth/callback"

type authMockSuite struct {
	suite.Suite

	db  *dbt.TestDb
	api *httpcli.Client
	srv *httptest.Server
}

func TestAuthMock(t *testing.T) {
	t.Parallel()
	suite.Run(t, &authMockSuite{})
}

func (s *authMockSuite) SetupTest() {
	ispTest, _ := test.New(s.T())
	s.db = dbt.New(ispTest, dbx.WithMigrationRunner("../migrations", ispTest.Logger()))

	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(s.remoteConfig())
	s.Require().NoError(err)
	s.srv, s.api = httpt.TestServer(ispTest, locatorCfg.HttpHandler)
}

func (s *authMockSuite) Test_Login_Redirect() {
	s.login()
}

func (s *authMockSuite) Test_Callback_HappyPath() {
	query, cookie := s.login()
	code, state := s.authorize(query)
	token := s.callback(code, state, cookie)
	s.Require().NotEmpty(token.AccessToken)
	s.Require().Equal(900, token.ExpiresIn)

	s.Require().Equal(1, s.db.Must().Count("select count(*) from app_user"))
	user := struct {
		Id       string
		Provider string
		Subject  string
	}{}
	s.db.Must().SelectRow(&user, "select id, provider, subject from app_user")
	s.Require().Equal("http://mock-oidc", user.Provider)
	s.Require().Equal("mock-user", user.Subject)

	me := s.me(token.AccessToken)
	s.Require().Equal(user.Id, me.Id)
}

func (s *authMockSuite) Test_Callback_RepeatLogin_SameUser() {
	query, cookie := s.login()
	code, state := s.authorize(query)
	first := s.callback(code, state, cookie)

	query, cookie = s.login()
	code, state = s.authorize(query)
	second := s.callback(code, state, cookie)

	s.Require().Equal(1, s.db.Must().Count("select count(*) from app_user"))
	s.Require().Equal(s.me(first.AccessToken), s.me(second.AccessToken))
}

func (s *authMockSuite) Test_Callback_ReusedCode() {
	query, cookie := s.login()
	code, state := s.authorize(query)
	s.callback(code, state, cookie)

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": code, "state": state}).
		Cookie(cookie).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeAuthFailed)
}

func (s *authMockSuite) Test_Callback_InvalidState() {
	query, cookie := s.login()
	code, _ := s.authorize(query)

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": code, "state": "wrong-state"}).
		Cookie(cookie).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeInvalidState)
}

func (s *authMockSuite) Test_Callback_NoStateCookie() {
	query, _ := s.login()
	code, state := s.authorize(query)

	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": code, "state": state}).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeInvalidState)
}

func (s *authMockSuite) Test_Callback_CodeFromPreviousInstance() {
	query, cookie := s.login()
	code, state := s.authorize(query)

	ispTest, _ := test.New(s.T())
	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(s.remoteConfig())
	s.Require().NoError(err)
	_, api := httpt.TestServer(ispTest, locatorCfg.HttpHandler)

	err = api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": code, "state": state}).
		Cookie(cookie).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusBadRequest, domain.ErrCodeAuthFailed)
}

func (s *authMockSuite) Test_MockEnabled_NoSigningKey() {
	cfg := s.remoteConfig()
	cfg.Auth.JwtSigningKey = ""
	api := s.serverWithConfig(cfg)

	err := api.Get("/path/auth/login").
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusInternalServerError, 900)
}

func (s *authMockSuite) Test_MockDisabled() {
	cfg := s.remoteConfig()
	cfg.Auth.Mock = false
	api := s.serverWithConfig(cfg)

	err := api.Get("/path/auth/login").
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	expectApiError(s.Require(), err, http.StatusInternalServerError, 900)
}

func (s *authMockSuite) Test_MockOverridesIssuer() {
	ispTest, _ := test.New(s.T())
	cfg := s.remoteConfig()
	cfg.Auth.IssuerUrl = "http://real-issuer"
	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(cfg)
	s.Require().NoError(err)
	s.srv, s.api = httpt.TestServer(ispTest, locatorCfg.HttpHandler)

	query, cookie := s.login()
	code, state := s.authorize(query)
	s.callback(code, state, cookie)

	user := struct {
		Provider string
	}{}
	s.db.Must().SelectRow(&user, "select provider from app_user")
	s.Require().Equal("http://mock-oidc", user.Provider)
}

func (s *authMockSuite) Test_MockConfig_MissingRedirectUrl() {
	cases := []struct {
		name        string
		redirectUrl string
	}{
		{"empty", ""},
		{"unparseable", "://bad"},
		{"no scheme", "localhost:9000/path/auth/callback"},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			ispTest, _ := test.New(s.T())
			cfg := s.remoteConfig()
			cfg.Auth.RedirectUrl = tc.redirectUrl
			locator := assembly.NewLocator(s.db, ispTest.Logger())
			_, err := locator.Config(cfg)
			s.Require().Error(err)
		})
	}
}

func (s *authMockSuite) remoteConfig() conf.Remote {
	cfg := getRemoteConfig()
	cfg.Auth = conf.Auth{
		Mock:          true,
		ClientId:      testClientId,
		ClientSecret:  "test-secret",
		RedirectUrl:   mockRedirectUrl,
		JwtSigningKey: testJwtSignKey,
		JwtTtlSec:     900,
	}
	return cfg
}

func (s *authMockSuite) serverWithConfig(cfg conf.Remote) *httpcli.Client {
	ispTest, _ := test.New(s.T())
	locator := assembly.NewLocator(s.db, ispTest.Logger())
	locatorCfg, err := locator.Config(cfg)
	s.Require().NoError(err)
	_, api := httpt.TestServer(ispTest, locatorCfg.HttpHandler)
	return api
}

func (s *authMockSuite) me(token string) domain.User {
	user := domain.User{}
	err := s.api.Post("/path/auth/me").
		Header("Authorization", "Bearer "+token).
		JsonResponseBody(&user).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	s.Require().NoError(err)
	return user
}

func (s *authMockSuite) login() (url.Values, *http.Cookie) {
	req, err := http.NewRequestWithContext(s.T().Context(), http.MethodGet, s.srv.URL+"/path/auth/login", nil)
	s.Require().NoError(err)
	resp, err := noRedirectClient().Do(req)
	s.Require().NoError(err)
	defer resp.Body.Close()

	s.Require().Equal(http.StatusFound, resp.StatusCode)
	location, err := url.Parse(resp.Header.Get("Location"))
	s.Require().NoError(err)
	s.Require().Equal("/path/mock-oidc/authorize", location.Path)

	query := location.Query()
	s.Require().Equal("code", query.Get("response_type"))
	s.Require().Equal(testClientId, query.Get("client_id"))
	s.Require().Equal(mockRedirectUrl, query.Get("redirect_uri"))
	s.Require().NotEmpty(query.Get("state"))
	s.Require().NotEmpty(query.Get("code_challenge"))
	s.Require().Equal("S256", query.Get("code_challenge_method"))

	var stateCookie *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "path_auth_state" {
			stateCookie = cookie
		}
	}
	s.Require().NotNil(stateCookie)
	s.Require().True(stateCookie.HttpOnly)

	return query, stateCookie
}

func (s *authMockSuite) authorize(query url.Values) (string, string) {
	req, err := http.NewRequestWithContext(s.T().Context(), http.MethodGet,
		s.srv.URL+"/path/mock-oidc/authorize?"+query.Encode(), nil)
	s.Require().NoError(err)
	resp, err := noRedirectClient().Do(req)
	s.Require().NoError(err)
	defer resp.Body.Close()

	s.Require().Equal(http.StatusFound, resp.StatusCode)
	location, err := url.Parse(resp.Header.Get("Location"))
	s.Require().NoError(err)
	s.Require().Equal(mockRedirectUrl, location.Scheme+"://"+location.Host+location.Path)

	code := location.Query().Get("code")
	state := location.Query().Get("state")
	s.Require().NotEmpty(code)
	s.Require().Equal(query.Get("state"), state)
	return code, state
}

func (s *authMockSuite) callback(code string, state string, cookie *http.Cookie) domain.Token {
	token := domain.Token{}
	err := s.api.Get("/path/auth/callback").
		QueryParams(map[string]any{"code": code, "state": state}).
		Cookie(cookie).
		JsonResponseBody(&token).
		StatusCodeToError().
		DoWithoutResponse(s.T().Context())
	s.Require().NoError(err)
	return token
}

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
