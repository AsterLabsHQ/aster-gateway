package main

import (
	"os"

	"github.com/AsterLabsHQ/aster-gateway/kratos/cmd/internal/process"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
)

func main() {
	os.Exit(process.RunHTTP(conf.RoleBusinessGateway, wireApp))
}
