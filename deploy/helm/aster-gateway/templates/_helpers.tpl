{{- define "aster.selector" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/part-of: aster
{{- end -}}

{{- define "aster.labels" -}}
{{ include "aster.selector" . }}
app.kubernetes.io/component: gateway
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/version: {{ .root.Values.image.tag | default .root.Chart.AppVersion | quote }}
helm.sh/chart: {{ .root.Chart.Name }}-{{ .root.Chart.Version }}
{{- end -}}

{{/* Drain, then StopTimeout, then the fixed budgets of kratos/README.md. */}}
{{- define "aster.grace" -}}
{{ add .Values.drainWaitSeconds (max 15 (add .Values.timeoutSeconds 5)) 15 }}
{{- end -}}
