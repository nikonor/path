package mockoidc

import (
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/txix-open/isp-kit/json"
	"github.com/txix-open/isp-kit/log"
)

const (
	accessTokenTtlSec = 3600
	idTokenTtl        = 5 * time.Minute
)

func (p *Provider) tokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	err := r.ParseForm()
	if err != nil {
		p.writeTokenError(w, r, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" {
		p.writeTokenError(w, r, http.StatusBadRequest, "invalid_request")
		return
	}
	err = p.codes.consume(r.Form.Get("code"), r.Form.Get("code_verifier"))
	if err != nil {
		p.writeTokenError(w, r, http.StatusBadRequest, "invalid_grant")
		return
	}

	now := time.Now()
	idToken := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": issuerUrl,
		"sub": subject,
		"aud": p.clientId,
		"iat": now.Unix(),
		"exp": now.Add(idTokenTtl).Unix(),
	})
	idToken.Header["kid"] = keyId
	signed, err := idToken.SignedString(p.key)
	if err != nil {
		p.logger.Error(r.Context(), "sign id token", log.String("error", err.Error()))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	p.writeJson(w, r, http.StatusOK, tokenResponse{
		AccessToken: randomHex(),
		TokenType:   "Bearer",
		ExpiresIn:   accessTokenTtlSec,
		IdToken:     signed,
	})
}

func (p *Provider) writeTokenError(w http.ResponseWriter, r *http.Request, status int, errorCode string) {
	p.logger.Warn(r.Context(), "token request rejected", log.String("errorCode", errorCode))
	p.writeJson(w, r, status, map[string]any{"error": errorCode})
}

func (p *Provider) writeJson(w http.ResponseWriter, r *http.Request, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		p.logger.Error(r.Context(), "marshal response", log.String("error", err.Error()))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

//nolint:tagliatelle // snake_case обязателен протоколом OAuth2
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IdToken     string `json:"id_token"`
}
