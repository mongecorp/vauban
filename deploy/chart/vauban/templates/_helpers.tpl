{{- define "vauban.selectorLabels" -}}
app.kubernetes.io/name: vauban
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "vauban.labels" -}}
{{ include "vauban.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "vauban.image" -}}
{{- $reference := .Values.image.repository -}}
{{- with .Values.image.registry }}{{ $reference = printf "%s/%s" . $reference }}{{ end -}}
{{ $reference }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "vauban.webImage" -}}
{{- $reference := .Values.web.repository -}}
{{- with .Values.image.registry }}{{ $reference = printf "%s/%s" . $reference }}{{ end -}}
{{ $reference }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "vauban.podDefaults" -}}
automountServiceAccountToken: false
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  seccompProfile: { type: RuntimeDefault }
{{- end }}

{{- define "vauban.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: { drop: [ALL] }
{{- end }}
