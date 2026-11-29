package routes

import (
	"net/http"

	"github.com/nikonor/path/controller"
	"github.com/nikonor/path/docs"

	"github.com/txix-open/isp-kit/cluster"
	"github.com/txix-open/isp-kit/common_endpoints"
	"github.com/txix-open/isp-kit/grpc"
	"github.com/txix-open/isp-kit/grpc/endpoint"
	httpEndpoint "github.com/txix-open/isp-kit/http/endpoint"
	"github.com/txix-open/isp-kit/http/router"
)

type Controllers struct {
	Object controller.Object
	Auth   controller.Auth
}

func EndpointDescriptors() []cluster.EndpointDescriptor {
	return endpointDescriptors(Controllers{})
}

func Handler(wrapper endpoint.Wrapper, c Controllers) *grpc.Mux {
	muxer := grpc.NewMux()
	// auth-эндпоинты только HTTP: их хендлеры требуют http.ResponseWriter и *http.Request
	for _, descriptor := range concatEndpoints(objectEndpoints(c), commonEndpoints()) {
		muxer.Handle(descriptor.Path, wrapper.Endpoint(descriptor.Handler))
	}
	return muxer
}

func HttpHandler(wrapper httpEndpoint.Wrapper, authWrapper httpEndpoint.Wrapper, c Controllers) *router.Router {
	muxer := router.New()
	for _, descriptor := range endpointDescriptors(c) {
		w := wrapper
		if descriptor.UserAuthRequired {
			w = authWrapper
		}
		muxer.Handler(descriptor.HttpMethod, "/"+descriptor.Path, w.Endpoint(descriptor.Handler))
	}
	return muxer
}

func endpointDescriptors(c Controllers) []cluster.EndpointDescriptor {
	return concatEndpoints(
		objectEndpoints(c),
		authEndpoints(c),
		commonEndpoints(),
	)
}

func authEndpoints(c Controllers) []cluster.EndpointDescriptor {
	return []cluster.EndpointDescriptor{{
		Path:             "path/auth/login",
		Inner:            false,
		UserAuthRequired: false,
		HttpMethod:       http.MethodGet,
		Handler:          c.Auth.Login,
	}, {
		Path:             "path/auth/callback",
		Inner:            false,
		UserAuthRequired: false,
		HttpMethod:       http.MethodGet,
		Handler:          c.Auth.Callback,
	}, {
		Path:             "path/auth/me",
		Inner:            false,
		UserAuthRequired: true,
		HttpMethod:       http.MethodPost,
		Handler:          c.Auth.Me,
	}}
}

func objectEndpoints(c Controllers) []cluster.EndpointDescriptor {
	return []cluster.EndpointDescriptor{{
		Path:             "path/object/all",
		Inner:            false,
		UserAuthRequired: false,
		HttpMethod:       http.MethodPost,
		Handler:          c.Object.All,
	}, {
		Path:             "path/object/get_by_id",
		Inner:            false,
		UserAuthRequired: false,
		HttpMethod:       http.MethodPost,
		Handler:          c.Object.GetById,
	}}
}

func commonEndpoints() []cluster.EndpointDescriptor {
	return common_endpoints.CommonEndpoints(
		"path",
		common_endpoints.WithSwaggerEndpoint(docs.SwaggerJson),
	)
}

func concatEndpoints(endpoints ...[]cluster.EndpointDescriptor) []cluster.EndpointDescriptor {
	var result []cluster.EndpointDescriptor
	for _, e := range endpoints {
		result = append(result, e...)
	}
	return result
}
