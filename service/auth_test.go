package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/nikonor/path/entity"
	"github.com/nikonor/path/service"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"github.com/txix-open/isp-kit/errors"
	"golang.org/x/oauth2"
)

const testSigningKey = "test-signing-key"

type fakeProvider struct {
	subject     string
	exchangeErr error

	lastState     string
	lastChallenge string
	lastVerifier  string
}

func (p *fakeProvider) ProviderName() string {
	return "fake-issuer"
}

func (p *fakeProvider) AuthCodeUrl(_ context.Context, state string, codeChallenge string) (string, error) {
	p.lastState = state
	p.lastChallenge = codeChallenge
	return "https://provider/authorize?state=" + state, nil
}

func (p *fakeProvider) Exchange(_ context.Context, _ string, codeVerifier string) (string, error) {
	p.lastVerifier = codeVerifier
	return p.subject, p.exchangeErr
}

type fakeUsers struct {
	byKey map[string]*entity.User
	byId  map[string]*entity.User

	upsertedProvider string
	upsertedSubject  string
}

func newFakeUsers() *fakeUsers {
	return &fakeUsers{
		byKey: make(map[string]*entity.User),
		byId:  make(map[string]*entity.User),
	}
}

func (u *fakeUsers) Upsert(_ context.Context, provider string, subject string) (*entity.User, error) {
	u.upsertedProvider = provider
	u.upsertedSubject = subject

	key := provider + "/" + subject
	if user, ok := u.byKey[key]; ok {
		return user, nil
	}
	user := &entity.User{
		Id:       "user-1",
		Provider: provider,
		Subject:  subject,
	}
	u.byKey[key] = user
	u.byId[user.Id] = user
	return user, nil
}

func (u *fakeUsers) Get(_ context.Context, id string) (*entity.User, error) {
	user, ok := u.byId[id]
	if !ok {
		return nil, entity.ErrUserNotFound
	}
	return user, nil
}

func newTestAuth(provider *fakeProvider, users *fakeUsers) service.Auth {
	return service.NewAuth(provider, users, testSigningKey, 15*time.Minute)
}

func TestAuth_Login(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	provider := &fakeProvider{subject: "subject-1"}
	s := newTestAuth(provider, newFakeUsers())

	url, stateCookie, err := s.Login(context.Background())
	require.NoError(err)
	require.Contains(url, provider.lastState)
	require.NotEmpty(provider.lastState)
	require.NotEmpty(provider.lastChallenge)
	require.NotEmpty(stateCookie)

	_, err = s.ParseToken(stateCookie)
	require.ErrorIs(err, entity.ErrInvalidToken)
}

func TestAuth_Callback_HappyPath(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	provider := &fakeProvider{subject: "subject-1"}
	users := newFakeUsers()
	s := newTestAuth(provider, users)

	_, stateCookie, err := s.Login(context.Background())
	require.NoError(err)

	token, err := s.Callback(context.Background(), stateCookie, "code", provider.lastState)
	require.NoError(err)
	require.NotEmpty(token.AccessToken)
	require.Equal(900, token.ExpiresIn)

	require.Equal("fake-issuer", users.upsertedProvider)
	require.Equal("subject-1", users.upsertedSubject)
	require.Equal(provider.lastChallenge, oauth2.S256ChallengeFromVerifier(provider.lastVerifier))

	userId, err := s.ParseToken(token.AccessToken)
	require.NoError(err)
	require.Equal("user-1", userId)
}

func TestAuth_Callback_RepeatLogin_SameUser(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	provider := &fakeProvider{subject: "subject-1"}
	s := newTestAuth(provider, newFakeUsers())

	_, stateCookie, err := s.Login(context.Background())
	require.NoError(err)
	first, err := s.Callback(context.Background(), stateCookie, "code", provider.lastState)
	require.NoError(err)

	_, stateCookie, err = s.Login(context.Background())
	require.NoError(err)
	second, err := s.Callback(context.Background(), stateCookie, "code", provider.lastState)
	require.NoError(err)

	firstId, err := s.ParseToken(first.AccessToken)
	require.NoError(err)
	secondId, err := s.ParseToken(second.AccessToken)
	require.NoError(err)
	require.Equal(firstId, secondId)
}

func TestAuth_Callback_InvalidState(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	provider := &fakeProvider{subject: "subject-1"}
	s := newTestAuth(provider, newFakeUsers())

	_, stateCookie, err := s.Login(context.Background())
	require.NoError(err)

	_, err = s.Callback(context.Background(), stateCookie, "code", "wrong-state")
	require.ErrorIs(err, entity.ErrInvalidState)

	_, err = s.Callback(context.Background(), stateCookie, "code", "")
	require.ErrorIs(err, entity.ErrInvalidState)

	_, err = s.Callback(context.Background(), "", "code", provider.lastState)
	require.ErrorIs(err, entity.ErrInvalidState)

	_, err = s.Callback(context.Background(), stateCookie+"tampered", "code", provider.lastState)
	require.ErrorIs(err, entity.ErrInvalidState)
}

func TestAuth_Callback_ExchangeFailed(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	provider := &fakeProvider{exchangeErr: errors.New("provider unavailable")}
	s := newTestAuth(provider, newFakeUsers())

	_, stateCookie, err := s.Login(context.Background())
	require.NoError(err)

	_, err = s.Callback(context.Background(), stateCookie, "code", provider.lastState)
	require.ErrorIs(err, entity.ErrAuthFailed)
}

func TestAuth_ParseToken_Invalid(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	s := newTestAuth(&fakeProvider{}, newFakeUsers())

	_, err := s.ParseToken("garbage")
	require.ErrorIs(err, entity.ErrInvalidToken)

	expired, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"typ": "access",
		"sub": "user-1",
		"exp": time.Now().Add(-time.Minute).Unix(),
	}).SignedString([]byte(testSigningKey))
	require.NoError(err)

	_, err = s.ParseToken(expired)
	require.ErrorIs(err, entity.ErrInvalidToken)

	foreign, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"typ": "access",
		"sub": "user-1",
		"exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString([]byte("another-key"))
	require.NoError(err)

	_, err = s.ParseToken(foreign)
	require.ErrorIs(err, entity.ErrInvalidToken)
}

func TestAuth_Disabled(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	s := service.NewAuth(&fakeProvider{}, newFakeUsers(), "", time.Minute)

	_, _, err := s.Login(context.Background())
	require.ErrorIs(err, entity.ErrAuthDisabled)

	_, err = s.Callback(context.Background(), "cookie", "code", "state")
	require.ErrorIs(err, entity.ErrAuthDisabled)

	_, err = s.ParseToken("token")
	require.ErrorIs(err, entity.ErrAuthDisabled)
}

func TestAuth_GetUser_NotFound(t *testing.T) {
	t.Parallel()
	require := require.New(t)

	s := newTestAuth(&fakeProvider{}, newFakeUsers())

	_, err := s.GetUser(context.Background(), "unknown")
	require.ErrorIs(err, entity.ErrUserNotFound)
}
