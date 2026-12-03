package mockoidc

import (
	"net/http"
	"net/url"

	"github.com/txix-open/isp-kit/log"
)

func (p *Provider) AuthorizeHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		redirectUri := query.Get("redirect_uri")
		if query.Get("response_type") != "code" ||
			query.Get("client_id") == "" ||
			redirectUri == "" ||
			query.Get("state") == "" ||
			query.Get("code_challenge") == "" ||
			query.Get("code_challenge_method") != "S256" {
			p.logger.Warn(r.Context(), "authorize request rejected")
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		redirect, err := url.Parse(redirectUri)
		if err != nil || redirect.Scheme == "" || redirect.Host == "" {
			p.logger.Warn(r.Context(), "authorize request rejected", log.String("reason", "invalid redirectUri"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		code := p.codes.issue(query.Get("code_challenge"))
		params := redirect.Query()
		params.Set("code", code)
		params.Set("state", query.Get("state"))
		redirect.RawQuery = params.Encode()
		//nolint:gosec // OAuth authorize: redirect_uri строится нашим Oidc из конфига, мок только для dev/test
		http.Redirect(w, r, redirect.String(), http.StatusFound)
	}
}
