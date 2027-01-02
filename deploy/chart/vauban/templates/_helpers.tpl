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

{{- define "vauban.durableStoreEnv" -}}
{{- with .Values.registry.store -}}
- name: VAUBAN_S3_ENDPOINT
  value: {{ required "registry.store.endpoint is the durable store's URL" .endpoint | quote }}
- name: VAUBAN_S3_REGION
  value: {{ required "registry.store.region is the durable store's region" .region | quote }}
- name: VAUBAN_S3_BUCKET
  value: {{ required "registry.store.bucket is the durable store's bucket" .bucket | quote }}
- name: VAUBAN_S3_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ required "registry.store.credentialsSecret.name must name the Secret holding the store's credentials" .credentialsSecret.name }}
      key: {{ .credentialsSecret.accessKeyIdKey }}
- name: VAUBAN_S3_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .credentialsSecret.name }}
      key: {{ .credentialsSecret.secretAccessKeyKey }}
{{- end }}
{{- end }}

{{- define "vauban.auditDatabaseEnv" -}}
{{- with .Values.registry.auditDatabaseSecret -}}
- name: VAUBAN_AUDIT_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ required "registry.auditDatabaseSecret.name must name the Secret holding the audit writer's URL" .name }}
      key: {{ .key }}
{{- end }}
{{- end }}

{{- define "vauban.sessionEnv" -}}
{{- with .Values.serve.session.idleSeconds }}
- name: VAUBAN_SESSION_IDLE_SECONDS
  value: {{ . | int64 | quote }}
{{- end }}
{{- with .Values.serve.session.absoluteSeconds }}
- name: VAUBAN_SESSION_ABSOLUTE_SECONDS
  value: {{ . | int64 | quote }}
{{- end }}
{{- end }}

{{- define "vauban.totpKeysEnv" -}}
{{- with .Values.serve.totpKeysSecret.name -}}
- name: VAUBAN_TOTP_KEYS
  valueFrom:
    secretKeyRef:
      name: {{ . }}
      key: {{ $.Values.serve.totpKeysSecret.key }}
{{- end }}
{{- end }}

{{- /* Bytes of disk the read cache claims at startup, zero while the registry is off. */}}
{{- define "vauban.diskCacheSize" -}}
{{- if .Values.registry.enabled }}{{ int64 .Values.registry.cacheDiskSize }}{{ else }}0{{ end }}
{{- end }}

{{- /* The cache volume: the claimed store and the filesystem's own bookkeeping, 64 MiB. */}}
{{- define "vauban.cacheVolumeSize" -}}
{{ add (include "vauban.diskCacheSize" . | int64) 67108864 }}
{{- end }}

{{- /* The resources given first, with the ephemeral storage of volumes as large as the bytes given second and of 64 MiB of logs. */}}
{{- define "vauban.resourcesWithStorage" -}}
{{- $storage := dict "ephemeral-storage" (add (index . 1) 67108864 | toString) }}
{{- toYaml (mergeOverwrite (deepCopy (index . 0)) (dict "requests" $storage "limits" (deepCopy $storage))) }}
{{- end }}

{{- /* The bytes of a Kubernetes size, such as 2Gi. */}}
{{- define "vauban.bytes" -}}
{{- $size := kindIs "float64" . | ternary (int64 .) . | toString }}
{{- if not (regexMatch "^[0-9]+(\\.[0-9]+)?([KMGT]i|[kMGT])?$" $size) }}
{{- fail (printf "'%s' is not a size such as 2Gi" $size) }}
{{- end }}
{{- $unit := regexFind "[A-Za-z]+$" $size }}
{{- $bytes := dict "" 1 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 }}
{{- mulf (trimSuffix $unit $size) (get $bytes $unit) | int64 }}
{{- end }}

{{- define "vauban.halfOfServeMemory" -}}
{{- $limit := dig "limits" "memory" "" .Values.serve.resources }}
{{- if not $limit }}
{{- fail "serve.autoscaling needs serve.resources.limits.memory, which it keeps half of free, or serve.autoscaling.memoryPerReplica" }}
{{- end }}
{{- div (include "vauban.bytes" $limit | int64) 2 }}
{{- end }}

{{- define "vauban.prometheusUrl" -}}
{{- required "serve.autoscaling and work.autoscaling need monitoring.prometheusUrl, which KEDA asks for what they scale on" .Values.monitoring.prometheusUrl | quote }}
{{- end }}

{{- /* The host people reach Vauban at, through whichever edge the chart routes. */}}
{{- define "vauban.publicHost" -}}
{{- if .Values.ingress.enabled }}{{ .Values.ingress.host }}
{{- else if .Values.gateway.enabled }}{{ .Values.gateway.host }}
{{- end }}
{{- end }}

{{- define "vauban.telemetryEnv" -}}
{{- with .Values.telemetry.otlp -}}
{{- with .endpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ . | quote }}
{{- end }}
{{- with .headersSecret.name }}
- name: OTEL_EXPORTER_OTLP_HEADERS
  valueFrom:
    secretKeyRef:
      name: {{ . }}
      key: {{ $.Values.telemetry.otlp.headersSecret.key }}
{{- end }}
{{- end }}
{{- end }}

{{/* The operator's own trusted root, for whichever command checks signatures. */}}
{{- define "vauban.trustedRootEnv" -}}
{{- if .Values.registry.trustedRootConfigMap.name -}}
- name: VAUBAN_TRUSTED_ROOT
  value: /etc/vauban/trusted-root/trusted_root.json
{{- end }}
{{- end }}

{{- define "vauban.trustedRootMount" -}}
{{- if .Values.registry.trustedRootConfigMap.name -}}
- name: trusted-root
  mountPath: /etc/vauban/trusted-root
  readOnly: true
{{- end }}
{{- end }}

{{- define "vauban.trustedRootVolume" -}}
{{- with .Values.registry.trustedRootConfigMap -}}
{{- if .name -}}
- name: trusted-root
  configMap:
    name: {{ .name }}
    items:
      - key: {{ .key }}
        path: trusted_root.json
{{- end }}
{{- end }}
{{- end }}

{{- /* How a command goes out: through the operator's proxy, but never to the cluster, the store or
the collector, and trusting the operator's certificate authority beside the image's own roots. */}}
{{- define "vauban.outboundEnv" -}}
{{- with .Values.outbound.proxy -}}
{{- if .url }}
- name: HTTPS_PROXY
  value: {{ .url | quote }}
- name: HTTP_PROXY
  value: {{ .url | quote }}
- name: NO_PROXY
  value: {{ include "vauban.reachedDirectly" $ | quote }}
{{- end }}
{{- end }}
{{- if .Values.outbound.certificateAuthorityConfigMap.name }}
- name: SSL_CERT_FILE
  value: /etc/vauban/certificate-authority/ca.crt
- name: SSL_CERT_DIR
  value: /etc/ssl/certs
{{- end }}
{{- end }}

{{/* The Secrets service accounts take their tokens from, each once, as JSON. */}}
{{- define "vauban.pullSecrets" -}}
{{- $names := list }}
{{- range $name, $account := dig "service-accounts" dict (.Values.registry.access | default dict) }}
{{- if hasKey ($account | default dict) "token" }}
{{- $token := $account.token }}
{{- if not (and (kindIs "map" $token) (get ($token | default dict) "secret")) }}
{{- fail (printf "registry.access.service-accounts.%s.token must name a Secret, as {secret: <name>}" $name) }}
{{- end }}
{{- $names = append $names $token.secret }}
{{- end }}
{{- end }}
{{- $names | uniq | sortAlpha | toJson }}
{{- end }}

{{- define "vauban.mostReplicas" -}}
{{- .autoscaling.enabled | ternary .autoscaling.maxReplicas .replicas }}
{{- end }}

{{- define "vauban.checkConnections" -}}
{{- $perServe := 31 }}
{{- $perWork := 8 }}
{{- $tasks := 15 }}
{{- $steady := mul $perServe (include "vauban.mostReplicas" .Values.serve) }}
{{- if .Values.registry.enabled }}
{{- $steady = add $steady (mul $perWork (include "vauban.mostReplicas" .Values.work)) }}
{{- end }}
{{- $needed := add (mul 2 $steady) $tasks .Values.database.otherConnections }}
{{- if gt $needed (int64 .Values.database.maxConnections) }}
{{- fail (printf "at its most replicas this install needs %d connections, and database.maxConnections is %d: raise PostgreSQL's max_connections, then this value, or run fewer replicas" $needed (int64 .Values.database.maxConnections)) }}
{{- end }}
{{- end }}

{{- define "vauban.advisoriesStaleAfterHours" -}}
{{- $hours := toString .Values.maintain.advisories.staleAfterHours }}
{{- if not (regexMatch "^[1-9][0-9]*$" $hours) }}
{{- fail "maintain.advisories.staleAfterHours must be a whole number of hours, 1 or more" }}
{{- end }}
{{- $hours }}
{{- end }}

{{- define "vauban.reachedDirectly" -}}
{{- $proxy := urlParse .Values.outbound.proxy.url }}
{{- if not (has $proxy.scheme (list "http" "https")) }}
{{- fail "outbound.proxy.url must start with http:// or https://" }}
{{- end }}
{{- if $proxy.userinfo }}
{{- fail "outbound.proxy.url must hold no user or password" }}
{{- end }}
{{- $_ := include "vauban.hostOf" (list "outbound.proxy.url" .Values.outbound.proxy.url) }}
{{- $exceptions := .Values.outbound.proxy.exceptions }}
{{- if not (kindIs "slice" $exceptions) }}
{{- fail "outbound.proxy.exceptions must be a list" }}
{{- end }}
{{- range $exceptions }}
{{- if or (contains "://" .) (contains "*" .) (contains "[" .) (regexMatch "^[^:]*:[^:]*$" .) }}
{{- fail "outbound.proxy.exceptions are hosts, domains or CIDR blocks, with no scheme, port, bracket or wildcard" }}
{{- end }}
{{- end }}
{{- $hosts := list "localhost" "127.0.0.1" ".svc" ".cluster.local" }}
{{- if .Values.registry.enabled }}
{{- $hosts = append $hosts (include "vauban.hostOf" (list "registry.store.endpoint" .Values.registry.store.endpoint)) }}
{{- end }}
{{- with .Values.telemetry.otlp.endpoint }}
{{- $hosts = append $hosts (include "vauban.hostOf" (list "telemetry.otlp.endpoint" .)) }}
{{- end }}
{{- concat $hosts $exceptions | join "," }}
{{- end }}

{{- /* The host of the URL a setting names, which must name one. */}}
{{- define "vauban.hostOf" -}}
{{- $host := (urlParse (index . 1)).hostname }}
{{- if not $host }}
{{- fail (printf "%s must be a URL naming its host, such as http://<host>:<port>" (index . 0)) }}
{{- end }}
{{- $host }}
{{- end }}

{{- define "vauban.certificateAuthorityMount" -}}
{{- if .Values.outbound.certificateAuthorityConfigMap.name -}}
- name: certificate-authority
  mountPath: /etc/vauban/certificate-authority
  readOnly: true
{{- end }}
{{- end }}

{{- define "vauban.certificateAuthorityVolume" -}}
{{- with .Values.outbound.certificateAuthorityConfigMap -}}
{{- if .name -}}
- name: certificate-authority
  configMap:
    name: {{ .name }}
    items:
      - key: {{ .key }}
        path: ca.crt
{{- end }}
{{- end }}
{{- end }}

{{- define "vauban.dnsEgress" -}}
{{- with .dns.namespaceSelector }}
- to:
    - namespaceSelector:
        {{- toYaml . | nindent 8 }}
      {{- with $.dns.podSelector }}
      podSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
  ports:
    - { protocol: UDP, port: 53 }
    - { protocol: TCP, port: 53 }
{{- else }}
- ports:
    - { protocol: UDP, port: 53 }
    - { protocol: TCP, port: 53 }
{{- end }}
{{- end -}}

{{- define "vauban.egress" -}}
{{- include "vauban.dnsEgress" . }}
{{- with .egress }}
{{ toYaml . }}
{{- else }}
- {}
{{- end }}
{{- end -}}
