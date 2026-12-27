package archguard

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Include transitive dependencies. A shared helper must not pull the worker,
// database driver, application handlers or command dispatcher into a gateway.
func TestGatewayDependencies(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "./cmd/business-gateway", "./cmd/openapi-gateway")
	cmd.Dir = filepath.Join("..", "..")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v: %s", err, output)
	}
	for _, dep := range strings.Fields(string(output)) {
		if local, ok := strings.CutPrefix(dep, "github.com/AsterLabsHQ/aster-gateway/kratos/"); ok {
			switch local {
			case "cmd/business-gateway", "cmd/openapi-gateway", "cmd/internal/process",
				"internal/infra/discovery", "internal/conf", "internal/server/gateway", "internal/server/httpbase",
				"internal/server/lifecycle", "internal/service/httperr", "pkg/telemetry", "pkg/tlsidentity":
			default:
				t.Errorf("unexpected gateway dependency %s", local)
			}
		}
		for _, driver := range []string{"github.com/AsterLabsHQ/aster-server", "github.com/jackc/pgx", "github.com/aws/aws-sdk-go-v2", "github.com/twmb/franz-go"} {
			if strings.HasPrefix(dep, driver) {
				t.Errorf("gateway must not include %s", dep)
			}
		}
	}
}

func TestInfrastructureBoundary(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", "./...")
	cmd.Dir = filepath.Join("..", "..")
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("list imports: %v: %s", err, data)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		owner, imports, _ := strings.Cut(line, " ")
		if strings.Contains(imports, "github.com/nacos-group/") && !strings.HasSuffix(owner, "/internal/infra/discovery") {
			t.Errorf("provider-specific import in %s", owner)
		}
	}
}
