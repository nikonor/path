package assembly

import (
	"github.com/nikonor/path/conf"
	"github.com/nikonor/path/controller"
	"github.com/nikonor/path/repository"
	"github.com/nikonor/path/routes"
	"github.com/nikonor/path/service"
	"github.com/nikonor/path/transaction"
	"net/http"
	"time"

	"github.com/txix-open/grmq/consumer"
	"github.com/txix-open/isp-kit/db"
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

func (l Locator) Config(cfg conf.Remote) LocatorConfig {
	objectRepo := repository.NewObject(l.db)
	objectService := service.NewObject(objectRepo)
	objectController := controller.NewObject(objectService)

	userRepo := repository.NewUser(l.db)
	oidcRepo := repository.NewOidc(cfg.Auth.IssuerUrl, cfg.Auth.ClientId, cfg.Auth.ClientSecret, cfg.Auth.RedirectUrl)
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

	txManager := transaction.NewManager(l.db)
	msgService := service.NewMessage(l.logger, txManager)
	msgController := controller.NewMessage(msgService)

	handler := grmqx.NewResultHandler(l.logger, msgController)
	rmqHandler := cfg.Consumer.Config.DefaultConsumer(handler, grmqx.ConsumerLog(l.logger, true))

	return LocatorConfig{
		HttpHandler: httpHandler,
		GrpcHandler: grpcHandler,
		RmqHandler:  rmqHandler,
	}
}
