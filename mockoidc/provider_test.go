//nolint:testpackage // white-box: доступ к неэкспортируемым полям провайдера
package mockoidc

import (
	"encoding/base64"
	"io"
	"net/http"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	"github.com/txix-open/isp-kit/json"
	"github.com/txix-open/isp-kit/test"
)

const (
	testAuthorizeUrl = "http://localhost:9000/path/mock-oidc/authorize"
	testClientId     = "test-client"
)

func newTestProvider(t *testing.T) *Provider {
	t.Helper()
	ispTest, _ := test.New(t)
	p, err := New(ispTest.Logger(), testAuthorizeUrl, testClientId)
	require.NoError(t, err)
	return p
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)
	ctx := oidc.ClientContext(t.Context(), p.HttpClient())

	provider, err := oidc.NewProvider(ctx, p.IssuerUrl())
	require.NoError(t, err)
	require.Equal(t, testAuthorizeUrl, provider.Endpoint().AuthURL)
	require.Equal(t, issuerUrl+"/token", provider.Endpoint().TokenURL)

	resp := httpGet(t, p.HttpClient(), issuerUrl+"/.well-known/openid-configuration")
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	doc := discoveryDocument{}
	err = json.Unmarshal(body, &doc)
	require.NoError(t, err)
	require.Equal(t, issuerUrl, doc.Issuer)
	require.Equal(t, issuerUrl+"/jwks", doc.JwksUri)
	require.Equal(t, []string{"ES256"}, doc.IdTokenSigningAlgValuesSupported)
}

func TestJwks(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)

	resp := httpGet(t, p.HttpClient(), issuerUrl+"/jwks")
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	keys := jwksDocument{}
	err = json.Unmarshal(body, &keys)
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)

	key := keys.Keys[0]
	require.Equal(t, "EC", key.Kty)
	require.Equal(t, "P-256", key.Crv)
	require.Equal(t, "ES256", key.Alg)
	require.Equal(t, keyId, key.Kid)
	require.Equal(t, "sig", key.Use)

	x, err := base64.RawURLEncoding.DecodeString(key.X)
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString(key.Y)
	require.NoError(t, err)
	require.Equal(t, p.key.PublicKey.X.FillBytes(make([]byte, 32)), x)
	require.Equal(t, p.key.PublicKey.Y.FillBytes(make([]byte, 32)), y)
}

func TestRoundTrip_UnknownPath(t *testing.T) {
	t.Parallel()
	p := newTestProvider(t)

	resp := httpGet(t, p.HttpClient(), issuerUrl+"/nope")
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func httpGet(t *testing.T, cli *http.Client, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	return resp
}
