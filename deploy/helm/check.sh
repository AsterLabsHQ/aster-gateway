#!/usr/bin/env bash
# Offline checks of the chart. Needs Helm 3, yq 4 and jq.
set -euo pipefail
cd "$(dirname "$0")/../.."
chart=deploy/helm/aster-gateway
render() { helm template aster-gateway "$chart" --namespace aster -f "$chart/ci/$1.yaml" | yq -o=json -I=0 'select(. != null)' | jq -s .; }
fails() { # the message, then settings
  local want=$1 out
  shift
  if out=$(helm template aster-gateway "$chart" --namespace aster "$@" 2>&1); then echo "Accepted: $*" >&2; exit 1; fi
  grep -qF "$want" <<<"$out" || { echo "$out" >&2; exit 1; }
}
# Names, ports and identities that the programs and the backends rely on.
# The grace period follows the formula in kratos/README.md.
for case in minimal:45 full:70; do
  values=${case%:*}
  helm lint --quiet --strict "$chart" -f "$chart/ci/$values.yaml"
  render "$values" | jq -e --argjson grace "${case#*:}" '
    . as $all | {"business-gateway": 8080, "openapi-gateway": 8081} as $ports |
    def one($kind; $name): [$all[] | select(.kind == $kind and .metadata.name == $name)] | if length == 1 then .[0] else error("\($kind) \($name)") end;
    ([$all[] | select(.kind == "Secret")] | length == 0) and
    ($ports | to_entries | all(.key as $name | .value as $port |
      one("Deployment"; $name).spec.template.spec as $pod | $pod.containers[0] as $main |
      ($main.env | map({key: .name, value}) | from_entries) as $env | one("Certificate"; $name).spec as $cert |
      ($main.env | length) == ($env | length) and
      $pod.serviceAccountName == $name and $pod.automountServiceAccountToken == false and
      $pod.terminationGracePeriodSeconds == $grace and $pod.securityContext.runAsNonRoot and
      $main.securityContext.readOnlyRootFilesystem and $main.securityContext.capabilities.drop == ["ALL"] and
      $main.ports[0].containerPort == $port and
      $env["ONES_\($name | ascii_upcase | gsub("-"; "_"))_ADDR"] == "0.0.0.0:\($port)" and
      $env.ONES_DISCOVERY_MODE == "k8s" and
      (["identity", "project", "workitem", "planning", "insights"] | all(. as $svc |
        $env["ONES_\($svc | ascii_upcase)_URL"] == "https://\($svc).aster.svc.cluster.local:8443")) and
      $cert.uris == ["spiffe://aster.local/ns/aster/sa/\($name)"] and
      ($cert.usages | contains(["client auth"])) and
      one("Service"; $name).spec.ports[0].targetPort == "http" and
      one("NetworkPolicy"; $name).spec.policyTypes == ["Ingress"]))' >/dev/null ||
    { echo "The rendered gateways do not match the programs: $values" >&2; exit 1; }
done
fails "primaryDomain is required" --set tls.issuerRef.name=ca
fails "tls.issuerRef.name is required" --set primaryDomain=aster.example.invalid
echo "Helm chart checked"
