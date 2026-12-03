package assembly

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/nikonor/path/conf"
	"github.com/nikonor/path/controller"
	"github.com/nikonor/path/mockoidc"
	"github.com/nikonor/path/repository"
	"github.com/nikonor/path/routes"
	"github.com/nikonor/path/service"
	"github.com/nikonor/path/transaction"

	"github.com/txix-open/grmq/consumer"
	"github.com/txix-open/isp-kit/db"
	"github.com/txix-open/isp-kit/errors"
	"github.com/txix-open/isp-kit/grmqx"
	"github.com/txix-open/isp-kit/grpc"
	"github.com/txix-open/isp-kit/grpc/endpoint"
	"github.com/txix-open/isp-kit/grpc/endpoint/grpclog"
	httpEndpoint "github.com/txix-open/isp-kit/http/endpoint"
	"github.com/txix-open/isp-kit/http/endpoint/httplog"
	"github.com/txix-open/isp-kit/log"
)

type DB interface {
	db.DB
	db.Transactional
}

type Locator struct {
	db     DB
	logger log.Logger
}

type LocatorConfig struct {
	HttpHandler http.Handler
	GrpcHandler *grpc.Mux
	RmqHandler  consumer.Consumer
}

func NewLocator(db DB, logger log.Logger) Locator {
	return Locator{
		db:     db,
		logger: logger,
	}
}

func (l Locator) Config(cfg conf.Remote) (LocatorConfig, error) {
	objectRepo := repository.NewObject(l.db)
	objectService := service.NewObject(objectRepo)
	objectController := controller.NewObject(objectService)

	userRepo := repository.NewUser(l.db)
	var oidcRepo *repository.Oidc
	var mock *mockoidc.Provider
	if cfg.Auth.Mock {
		var err error
		mock, err = newMockProvider(l.logger, cfg.Auth)
		if err != nil {
			return LocatorConfig{}, err
		}
		oidcRepo = repository.NewOidc(mock.IssuerUrl(), cfg.Auth.ClientId, cfg.Auth.ClientSecret,
			cfg.Auth.RedirectUrl, repository.WithHttpClient(mock.HttpClient()))
	} else {
		oidcRepo = repository.NewOidc(cfg.Auth.IssuerUrl, cfg.Auth.ClientId, cfg.Auth.ClientSecret, cfg.Auth.RedirectUrl)
	}
	authService := service.NewAuth(oidcRepo, userRepo, cfg.Auth.JwtSigningKey, time.Duration(cfg.Auth.JwtTtlSec)*time.Second)
	authController := controller.NewAuth(authService, cfg.Auth.FrontendUrl)

	c := routes.Controllers{
		Object: objectController,
		Auth:   authController,
	}
	mapper := endpoint.DefaultWrapper(l.logger, grpclog.Log(l.logger, true))
	grpcHandler := routes.Handler(mapper, c)

	wrapper := httpEndpoint.DefaultWrapper(l.logger, httplog.Log(l.logger, true))
	authWrapper := httpEndpoint.DefaultWrapper(l.logger, httplog.Log(l.logger, true), controller.AuthMiddleware(authService))
	httpHandler := routes.HttpHandler(wrapper, authWrapper, c)
	if mock != nil {
		httpHandler.GET("/path/mock-oidc/authorize", mock.AuthorizeHandler())
	}

	txManager := transaction.NewManager(l.db)
	msgService := service.NewMessage(l.logger, txManager)
	msgController := controller.NewMessage(msgService)

	handler := grmqx.NewResultHandler(l.logger, msgController)
	rmqHandler := cfg.Consumer.Config.DefaultConsumer(handler, grmqx.ConsumerLog(l.logger, true))

	return LocatorConfig{
		HttpHandler: httpHandler,
		GrpcHandler: grpcHandler,
		RmqHandler:  rmqHandler,
	}, nil
}

func newMockProvider(logger log.Logger, auth conf.Auth) (*mockoidc.Provider, error) {
	if auth.RedirectUrl == "" {
		return nil, errors.New("auth mock requires redirect url")
	}
	redirect, err := url.Parse(auth.RedirectUrl)
	if err != nil {
		return nil, errors.WithMessage(err, "parse redirect url")
	}
	if redirect.Scheme == "" || redirect.Host == "" {
		return nil, errors.Errorf("invalid redirect url %s", auth.RedirectUrl)
	}

	authorizeUrl := redirect.Scheme + "://" + redirect.Host + "/path/mock-oidc/authorize"
	mock, err := mockoidc.New(logger, authorizeUrl, auth.ClientId)
	if err != nil {
		return nil, errors.WithMessage(err, "create mock oidc provider")
	}

	logger.Warn(context.Background(), "auth mock enabled")
	if auth.IssuerUrl != "" {
		logger.Warn(context.Background(), "mock overrides issuer", log.String("issuerUrl", auth.IssuerUrl))
	}
	return mock, nil
}
