package controller

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/nikonor/path/domain"
	"github.com/nikonor/path/entity"

	"github.com/txix-open/isp-kit/errors"
	isphttp "github.com/txix-open/isp-kit/http"
	"github.com/txix-open/isp-kit/http/apierrors"
	"github.com/txix-open/isp-kit/log"
)

const (
	stateCookieName      = "path_auth_state"
	stateCookieMaxAgeSec = 300
)

type AuthService interface {
	Login(ctx context.Context) (string, string, error)
	Callback(ctx context.Context, stateCookie string, code string, state string) (*domain.Token, error)
	ParseToken(token string) (string, error)
	GetUser(ctx context.Context, id string) (*domain.User, error)
}

type Auth struct {
	s           AuthService
	frontendUrl string
}

func NewAuth(s AuthService, frontendUrl string) Auth {
	return Auth{
		s:           s,
		frontendUrl: frontendUrl,
	}
}

// Login
// @Tags auth
// @Summary Начать OAuth-логин
// @Description Редиректит на страницу авторизации OIDC-провайдера
// @Success 302
// @Failure 500 {object} apierrors.Error
// @Router /auth/login [GET]
func (c Auth) Login(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	url, stateCookie, err := c.s.Login(ctx)
	if err != nil {
		return authApiError(err)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    stateCookie,
		Path:     "/",
		MaxAge:   stateCookieMaxAgeSec,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, url, http.StatusFound)
	return nil
}

// Callback
// @Tags auth
// @Summary Завершить OAuth-логин
// @Description Обрабатывает callback провайдера, создаёт пользователя и выдаёт собственный JWT.
// @Description Если настроен frontendUrl - редирект на SPA с токеном в URL-фрагменте, иначе JSON
// @Produce json
// @Success 200 {object} domain.Token
// @Success 302 "Редирект на SPA (frontendUrl#access_token=...&expires_in=...)"
// @Failure 400 {object} apierrors.Error "Неверный state или отказ провайдера"
// @Failure 500 {object} apierrors.Error
// @Router /auth/callback [GET]
func (c Auth) Callback(ctx context.Context, w http.ResponseWriter, r *http.Request) (*domain.Token, error) {
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	stateCookie := ""
	cookie, err := r.Cookie(stateCookieName)
	if err == nil {
		stateCookie = cookie.Value
	}

	query := r.URL.Query()
	token, err := c.s.Callback(ctx, stateCookie, query.Get("code"), query.Get("state"))
	if err != nil {
		return nil, authApiError(err)
	}

	if c.frontendUrl != "" {
		fragment := url.Values{}
		fragment.Set("access_token", token.AccessToken)
		fragment.Set("expires_in", strconv.Itoa(token.ExpiresIn))
		http.Redirect(w, r, c.frontendUrl+"#"+fragment.Encode(), http.StatusFound)
		return nil, nil // nolint:nilnil // редирект уже записан в ResponseWriter
	}
	return token, nil
}

// Me
// @Tags auth
// @Summary Получить текущего пользователя
// @Description Возвращает идентификатор пользователя из JWT (Authorization: Bearer)
// @Produce json
// @Success 200 {object} domain.User
// @Failure 401 {object} apierrors.Error "Невалидный или отсутствующий токен"
// @Failure 500 {object} apierrors.Error
// @Router /auth/me [POST]
func (c Auth) Me(ctx context.Context) (*domain.User, error) {
	userId, ok := UserIdFromContext(ctx)
	if !ok {
		return nil, unauthorizedError(nil)
	}

	user, err := c.s.GetUser(ctx, userId)
	if err != nil {
		return nil, authApiError(err)
	}
	return user, nil
}

type userIdKeyType struct{}

func UserIdFromContext(ctx context.Context) (string, bool) {
	userId, ok := ctx.Value(userIdKeyType{}).(string)
	return userId, ok
}

type TokenParser interface {
	ParseToken(token string) (string, error)
}

func AuthMiddleware(tokens TokenParser) isphttp.Middleware {
	return func(next isphttp.HandlerFunc) isphttp.HandlerFunc {
		return func(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
			const prefix = "Bearer "
			header := r.Header.Get("Authorization")
			if !strings.HasPrefix(header, prefix) {
				return unauthorizedError(nil)
			}

			userId, err := tokens.ParseToken(strings.TrimPrefix(header, prefix))
			if err != nil {
				return unauthorizedError(err)
			}

			return next(context.WithValue(ctx, userIdKeyType{}, userId), w, r)
		}
	}
}

func unauthorizedError(err error) apierrors.Error {
	return apierrors.
		New(http.StatusUnauthorized, domain.ErrCodeInvalidToken, "unauthorized", err).
		WithLogLevel(log.WarnLevel)
}

func authApiError(err error) error {
	switch {
	case errors.Is(err, entity.ErrInvalidState):
		return apierrors.NewBusinessError(domain.ErrCodeInvalidState, "invalid auth state", err)
	case errors.Is(err, entity.ErrAuthFailed):
		return apierrors.NewBusinessError(domain.ErrCodeAuthFailed, "authorization failed", err)
	case errors.Is(err, entity.ErrInvalidToken):
		return unauthorizedError(err)
	case errors.Is(err, entity.ErrUserNotFound):
		return apierrors.
			New(http.StatusUnauthorized, domain.ErrCodeUserNotFound, "user not found", err).
			WithLogLevel(log.WarnLevel)
	default:
		return apierrors.NewInternalServiceError(err)
	}
}
