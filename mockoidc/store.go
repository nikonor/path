package mockoidc

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/txix-open/isp-kit/errors"
	"golang.org/x/oauth2"
)

const (
	codeTtl  = 5 * time.Minute
	codeSize = 16
)

var (
	errCodeUnknown  = errors.New("code unknown")
	errCodeExpired  = errors.New("code expired")
	errPkceMismatch = errors.New("pkce mismatch")
)

type codeEntry struct {
	challenge string
	expiresAt time.Time
}

type codeStore struct {
	mu    sync.Mutex
	codes map[string]codeEntry
	now   func() time.Time
}

func newCodeStore(now func() time.Time) *codeStore {
	return &codeStore{
		codes: make(map[string]codeEntry),
		now:   now,
	}
}

func (s *codeStore) issue(challenge string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.removeExpired()

	code := randomHex()
	s.codes[code] = codeEntry{
		challenge: challenge,
		expiresAt: s.now().Add(codeTtl),
	}
	return code
}

func (s *codeStore) consume(code string, verifier string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.codes[code]
	if !ok {
		return errCodeUnknown
	}
	if s.now().After(entry.expiresAt) {
		delete(s.codes, code)
		return errCodeExpired
	}
	if oauth2.S256ChallengeFromVerifier(verifier) != entry.challenge {
		return errPkceMismatch
	}
	delete(s.codes, code)
	return nil
}

func (s *codeStore) removeExpired() {
	now := s.now()
	for code, entry := range s.codes {
		if now.After(entry.expiresAt) {
			delete(s.codes, code)
		}
	}
}

func randomHex() string {
	buf := make([]byte, codeSize)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
