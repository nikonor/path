package mockoidc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/txix-open/isp-kit/errors"
	"github.com/txix-open/isp-kit/json"
	"github.com/txix-open/isp-kit/log"
)

const (
	issuerUrl         = "http://mock-oidc"
	subject           = "mock-user"
	keyId             = "mock-key"
	keyCoordinateSize = 32
)

type Provider struct {
	logger       log.Logger
	key          *ecdsa.PrivateKey
	codes        *codeStore
	authorizeUrl string
	clientId     string
}

func New(logger log.Logger, authorizeUrl string, clientId string) (*Provider, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.WithMessage(err, "generate key")
	}
	return &Provider{
		logger:       logger,
		key:          key,
		codes:        newCodeStore(time.Now),
		authorizeUrl: authorizeUrl,
		clientId:     clientId,
	}, nil
}

func (p *Provider) IssuerUrl() string {
	return issuerUrl
}

func (p *Provider) HttpClient() *http.Client {
	return &http.Client{Transport: p}
}

func (p *Provider) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Path {
	case "/.well-known/openid-configuration":
		return p.serveJson(http.StatusOK, p.discoveryDoc())
	case "/jwks":
		return p.serveJson(http.StatusOK, p.jwksDoc())
	case "/token":
		rec := httptest.NewRecorder()
		p.tokenHandler(rec, req)
		return rec.Result(), nil
	default:
		return p.serveJson(http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (p *Provider) serveJson(status int, value any) (*http.Response, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, errors.WithMessage(err, "marshal response")
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func (p *Provider) discoveryDoc() discoveryDocument {
	return discoveryDocument{
		Issuer:                           issuerUrl,
		AuthorizationEndpoint:            p.authorizeUrl,
		TokenEndpoint:                    issuerUrl + "/token",
		JwksUri:                          issuerUrl + "/jwks",
		IdTokenSigningAlgValuesSupported: []string{"ES256"},
	}
}

func (p *Provider) jwksDoc() jwksDocument {
	return jwksDocument{
		Keys: []jwk{{
			Kty: "EC",
			Kid: keyId,
			Use: "sig",
			Alg: "ES256",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(p.key.PublicKey.X.FillBytes(make([]byte, keyCoordinateSize))),
			Y:   base64.RawURLEncoding.EncodeToString(p.key.PublicKey.Y.FillBytes(make([]byte, keyCoordinateSize))),
		}},
	}
}

//nolint:tagliatelle // snake_case обязателен протоколом OIDC
type discoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	JwksUri                          string   `json:"jwks_uri"`
	IdTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}
