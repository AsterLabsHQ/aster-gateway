//go:build wireinject

package main

import (
	"github.com/go-kratos/kratos/v2"
	"github.com/google/wire"

	"github.com/AsterLabsHQ/aster-gateway/kratos/cmd/internal/process"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/gateway"
)

func wireApp(runtime *process.Runtime) (*kratos.App, func(), error) {
	panic(wire.Build(
		wire.FieldsOf(new(*process.Runtime), "Config", "Logger", "Telemetry", "Lifecycle"),
		gateway.BusinessRoutes, gateway.ProviderSet,
	))
}
