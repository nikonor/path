package conf

import (
	"reflect"

	"github.com/txix-open/isp-kit/dbx"
	"github.com/txix-open/isp-kit/grmqx"
	"github.com/txix-open/isp-kit/log"
	"github.com/txix-open/isp-kit/rc/schema"
	"github.com/txix-open/jsonschema"
)

// nolint: gochecknoinits
func init() {
	schema.CustomGenerators.Register("logLevel", func(field reflect.StructField, t *jsonschema.Schema) {
		t.Type = "string"
		t.Enum = []any{"debug", "info", "warn", "error", "fatal"}
	})
}

type Remote struct {
	Database dbx.Config
	Consumer Consumer
	Auth     Auth
	LogLevel log.Level `schemaGen:"logLevel" schema:"Уровень логирования"`
}

type Auth struct {
	Mock          bool   `schema:"Включить встроенный мок OIDC-провайдера (только dev/test). true — IssuerUrl игнорируется"`
	IssuerUrl     string `schema:"URL OIDC-провайдера (discovery). Пусто - авторизация выключена"`
	ClientId      string
	ClientSecret  string
	RedirectUrl   string `schema:"URL эндпоинта auth/callback, зарегистрированный у провайдера"`
	FrontendUrl   string `schema:"URL SPA для редиректа после логина. Пусто - callback отдаёт JSON"`
	JwtSigningKey string `schema:"Секрет подписи собственных JWT"`
	JwtTtlSec     int    `schema:"Время жизни собственного JWT, сек"`
}

type Consumer struct {
	Client grmqx.Connection
	Config grmqx.Consumer
}
