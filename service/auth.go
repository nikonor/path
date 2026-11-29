package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/nikonor/path/domain"
	"github.com/nikonor/path/entity"

	"github.com/golang-jwt/jwt/v5"
	"github.com/txix-open/isp-kit/errors"
	"golang.org/x/oauth2"
)

const (
	stateTtl       = 5 * time.Minute
	defaultJwtTtl  = 15 * time.Minute
	stateSize      = 16
	tokenTypeState = "state"
	tokenTypeAcces = "access"
)

type AuthProvider interface {
	ProviderName() string
	AuthCodeUrl(ctx context.Context, state string, codeChallenge string) (string, error)
	Exchange(ctx context.Context, code string, codeVerifier string) (string, error)
}

type UserRepo interface {
	Upsert(ctx context.Context, provider string, subject string) (*entity.User, error)
	Get(ctx context.Context, id string) (*entity.User, error)
}

type Auth struct {
	provider   AuthProvider
	users      UserRepo
	signingKey []byte
	jwtTtl     time.Duration
}

func NewAuth(provider AuthProvider, users UserRepo, signingKey string, jwtTtl time.Duration) Auth {
	if jwtTtl <= 0 {
		jwtTtl = defaultJwtTtl
	}
	return Auth{
		provider:   provider,
		users:      users,
		signingKey: []byte(signingKey),
		jwtTtl:     jwtTtl,
	}
}

func (s Auth) Login(ctx context.Context) (string, string, error) {
	if len(s.signingKey) == 0 {
		return "", "", entity.ErrAuthDisabled
	}

	stateBytes := make([]byte, stateSize)
	_, err := rand.Read(stateBytes)
	if err != nil {
		return "", "", errors.WithMessage(err, "generate state")
	}
	state := hex.EncodeToString(stateBytes)
	verifier := oauth2.GenerateVerifier()

	stateCookie, err := s.sign(authClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(stateTtl)),
		Typ:       tokenTypeState,
		State:     state,
		Verifier:  verifier,
	})
	if err != nil {
		return "", "", err
	}

	url, err := s.provider.AuthCodeUrl(ctx, state, oauth2.S256ChallengeFromVerifier(verifier))
	if err != nil {
		return "", "", errors.WithMessage(err, "build auth code url")
	}

	return url, stateCookie, nil
}

func (s Auth) Callback(ctx context.Context, stateCookie string, code string, state string) (*domain.Token, error) {
	if len(s.signingKey) == 0 {
		return nil, entity.ErrAuthDisabled
	}

	claims, err := s.parse(stateCookie, tokenTypeState)
	if err != nil || state == "" || claims.State != state {
		return nil, entity.ErrInvalidState
	}

	subject, err := s.provider.Exchange(ctx, code, claims.Verifier)
	if err != nil {
		if errors.Is(err, entity.ErrAuthDisabled) {
			return nil, errors.WithMessage(err, "exchange")
		}
		return nil, errors.Join(entity.ErrAuthFailed, err)
	}

	user, err := s.users.Upsert(ctx, s.provider.ProviderName(), subject)
	if err != nil {
		return nil, errors.WithMessage(err, "upsert user")
	}

	now := time.Now()
	token, err := s.sign(authClaims{
		Subject:   user.Id,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(s.jwtTtl)),
		Typ:       tokenTypeAcces,
	})
	if err != nil {
		return nil, err
	}

	return &domain.Token{
		AccessToken: token,
		ExpiresIn:   int(s.jwtTtl.Seconds()),
	}, nil
}

func (s Auth) ParseToken(token string) (string, error) {
	if len(s.signingKey) == 0 {
		return "", entity.ErrAuthDisabled
	}

	claims, err := s.parse(token, tokenTypeAcces)
	if err != nil {
		return "", entity.ErrInvalidToken
	}

	return claims.Subject, nil
}

func (s Auth) GetUser(ctx context.Context, id string) (*domain.User, error) {
	user, err := s.users.Get(ctx, id)
	if err != nil {
		return nil, errors.WithMessagef(err, "get user by id %s", id)
	}
	return &domain.User{Id: user.Id}, nil
}

type authClaims struct {
	jwt.RegisteredClaims

	Typ      string `json:"typ"`
	State    string `json:"state,omitempty"`
	Verifier string `json:"verifier,omitempty"`
}

func (s Auth) sign(claims authClaims) (string, error) {
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.signingKey)
	if err != nil {
		return "", errors.WithMessage(err, "sign token")
	}
	return token, nil
}

func (s Auth) parse(token string, typ string) (*authClaims, error) {
	claims := authClaims{}
	_, err := jwt.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		return s.signingKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil {
		return nil, errors.WithMessage(err, "parse token")
	}
	if claims.Typ != typ {
		return nil, errors.Errorf("unexpected token type %s", claims.Typ)
	}
	return &claims, nil
}
