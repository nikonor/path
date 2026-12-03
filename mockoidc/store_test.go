//nolint:testpackage // white-box: доступ к неэкспортируемому хранилищу кодов
package mockoidc

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestCodeStore_IssueConsume_HappyPath(t *testing.T) {
	t.Parallel()
	s := newCodeStore(time.Now)
	verifier := oauth2.GenerateVerifier()
	challenge := oauth2.S256ChallengeFromVerifier(verifier)

	code := s.issue(challenge)
	require.NotEmpty(t, code)

	err := s.consume(code, verifier)
	require.NoError(t, err)

	err = s.consume(code, verifier)
	require.ErrorIs(t, err, errCodeUnknown)
}

func TestCodeStore_Consume_UnknownCode(t *testing.T) {
	t.Parallel()
	s := newCodeStore(time.Now)

	err := s.consume("missing", oauth2.GenerateVerifier())
	require.ErrorIs(t, err, errCodeUnknown)
}

func TestCodeStore_Consume_Expired(t *testing.T) {
	t.Parallel()
	now := time.Now()
	s := newCodeStore(func() time.Time { return now })
	verifier := oauth2.GenerateVerifier()
	code := s.issue(oauth2.S256ChallengeFromVerifier(verifier))

	now = now.Add(codeTtl + time.Second)

	err := s.consume(code, verifier)
	require.ErrorIs(t, err, errCodeExpired)
	require.Empty(t, s.codes)
}

func TestCodeStore_Consume_PkceMismatch(t *testing.T) {
	t.Parallel()
	s := newCodeStore(time.Now)
	verifier := oauth2.GenerateVerifier()
	code := s.issue(oauth2.S256ChallengeFromVerifier(verifier))

	err := s.consume(code, "wrong-verifier")
	require.ErrorIs(t, err, errPkceMismatch)

	err = s.consume(code, verifier)
	require.NoError(t, err)
}

func TestCodeStore_ConcurrentAccess(t *testing.T) {
	t.Parallel()
	s := newCodeStore(time.Now)
	const workers = 32

	var wg sync.WaitGroup
	codes := sync.Map{}
	for range workers {
		wg.Go(func() {
			verifier := oauth2.GenerateVerifier()
			code := s.issue(oauth2.S256ChallengeFromVerifier(verifier))
			_, loaded := codes.LoadOrStore(code, true)
			assert.False(t, loaded)
			err := s.consume(code, verifier)
			assert.NoError(t, err)
		})
	}
	wg.Wait()
}
