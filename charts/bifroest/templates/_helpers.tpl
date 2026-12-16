{{- define "bifroest.name" -}}
  {{- default .Chart.Name .Values.nameOverride | trunc 54 | trimSuffix "-" -}}
{{- end -}}

{{- define "bifroest.fullname" -}}
  {{- if .Values.fullnameOverride -}}
    {{- .Values.fullnameOverride | trunc 54 | trimSuffix "-" -}}
  {{- else -}}
    {{- printf "%s-%s" .Release.Name (include "bifroest.name" .) | trunc 54 | trimSuffix "-" -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.sharedLoadBalancerName" -}}
  {{- $shared := default dict .Values.service.sharedLoadBalancer -}}
  {{- default (printf "%s-public" (include "bifroest.fullname" .)) $shared.name -}}
{{- end -}}

{{- define "bifroest.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bifroest.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "bifroest.labels" -}}
{{ include "bifroest.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "bifroest.image" -}}
  {{- if .Values.image.digest -}}
    {{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
  {{- else -}}
    {{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.watch" -}}
  {{- $watch := toString .Values.watch -}}
  {{- if has $watch (list "off" "false" "no" "0") -}}
    off
  {{- else if eq $watch "true" -}}
    preserve
  {{- else -}}
    {{- $watch -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.paths" -}}
  {{- if eq .Values.os "windows" -}}
    {{- dict "configuration" `C:\bifroest\config` "data" `C:\ProgramData\Engity\Bifroest` "tmp" `C:\bifroest\tmp` "separator" `\` | toYaml -}}
  {{- else -}}
    {{- dict "configuration" "/etc/engity/bifroest" "data" "/var/lib/engity/bifroest" "tmp" "/tmp" "separator" "/" | toYaml -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.nodeSelector" -}}
  {{- $selector := dict "kubernetes.io/os" .Values.os -}}
  {{- if eq .Values.os "windows" -}}
    {{- $_ := set $selector "kubernetes.io/arch" "amd64" -}}
    {{- $_ := set $selector "node.kubernetes.io/windows-build" "10.0.20348" -}}
  {{- end -}}
  {{- mergeOverwrite $selector (deepCopy .Values.nodeSelector) | toYaml -}}
{{- end -}}

{{- define "bifroest.podSecurityContext" -}}
  {{- $defaults := dict -}}
  {{- if eq .Values.os "windows" -}}
    {{- $defaults = dict "runAsNonRoot" true "windowsOptions" (dict "runAsUserName" "ContainerUser" "hostProcess" false) -}}
  {{- else -}}
    {{- $defaults = dict "runAsNonRoot" true "runAsUser" 10001 "runAsGroup" 10001 "fsGroup" 10001 "fsGroupChangePolicy" "OnRootMismatch" "seccompProfile" (dict "type" "RuntimeDefault") -}}
  {{- end -}}
  {{- mergeOverwrite $defaults (deepCopy .Values.podSecurityContext) | toYaml -}}
{{- end -}}

{{- define "bifroest.securityContext" -}}
  {{- $defaults := dict -}}
  {{- if ne .Values.os "windows" -}}
    {{- $defaults = dict "allowPrivilegeEscalation" false "readOnlyRootFilesystem" true "capabilities" (dict "drop" (list "ALL")) -}}
  {{- end -}}
  {{- mergeOverwrite $defaults (deepCopy .Values.securityContext) | toYaml -}}
{{- end -}}

{{- define "bifroest.configurationSource" -}}
  {{- if and (kindIs "string" .Values.configuration) (regexMatch "^(secret|configMap):" .Values.configuration) -}}
    {{- regexFind "^(secret|configMap)" .Values.configuration -}}
  {{- else -}}
    inline
  {{- end -}}
{{- end -}}

{{- define "bifroest.configurationName" -}}
  {{- $source := include "bifroest.configurationSource" . -}}
  {{- if eq $source "inline" -}}
    {{- include "bifroest.fullname" . -}}
  {{- else -}}
    {{- trimPrefix (printf "%s:" $source) .Values.configuration -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.configuration" -}}
  {{- if kindIs "map" .Values.configuration -}}
    {{- $paths := include "bifroest.paths" . | fromYaml -}}
    {{- $hostKey := printf "%s%sssh%shost" $paths.data $paths.separator $paths.separator -}}
    {{- $sessions := printf "%s%ssessions" $paths.data $paths.separator -}}
    {{- $defaults := dict "ssh" (dict "keys" (dict "hostKeys" (list $hostKey))) "session" (dict "storage" $sessions) -}}
    {{- mergeOverwrite $defaults (deepCopy .Values.configuration) | toYaml -}}
  {{- else -}}
    {{- .Values.configuration -}}
  {{- end -}}
{{- end -}}

{{/* Structural TLS selection only; security validation belongs to Bifröst. */}}
{{- define "bifroest.tlsSelection" -}}
  {{- $tls := .value -}}
  {{- $definitions := default dict .config.tls -}}
  {{- if not (kindIs "map" $definitions) -}}{{- fail "configuration.tls must be a mapping" -}}{{- end -}}
  {{- $automatic := or (and (not .present) .defaultWhenAbsent) (and .present (kindIs "string" $tls) (eq $tls "")) -}}
  {{- $enabled := and .present (not (kindIs "invalid" $tls)) -}}
  {{- $acme := false -}}
  {{- if $automatic -}}
    {{- $enabled = hasKey $definitions "default" -}}
    {{- if $enabled -}}{{- $tls = index $definitions "default" -}}{{- end -}}
  {{- else if and $enabled (kindIs "string" $tls) -}}
    {{- if not (hasKey $definitions $tls) -}}{{- fail "unknown TLS reference" -}}{{- end -}}
    {{- $tls = index $definitions $tls -}}
  {{- end -}}
  {{- if $enabled -}}
    {{- if not (kindIs "map" $tls) -}}{{- fail "TLS must select an inline mapping, not a reference chain" -}}{{- end -}}
  {{- else -}}
    {{- $tls = dict -}}
  {{- end -}}
  {{- if hasKey $tls "enabled" -}}
    {{- fail "TLS definitions do not accept enabled; set the listener's tls property to null to disable TLS" -}}
  {{- end -}}
  {{- if hasKey $tls "allowedNames" -}}{{- fail "TLS definitions contain unknown field allowedNames; set domains on the listener" -}}{{- end -}}
  {{- if and $enabled (hasKey $tls "acme") (not (kindIs "invalid" $tls.acme)) -}}
    {{- $automation := $tls.acme -}}
    {{- if not (kindIs "map" $automation) -}}{{- fail "TLS acme must be a mapping or null" -}}{{- end -}}
    {{- if hasKey $automation "enabled" -}}{{- fail "ACME does not accept enabled; omit acme or use null to disable it" -}}{{- end -}}
    {{- if not (and (kindIs "bool" $automation.acceptTerms) $automation.acceptTerms) -}}{{- fail "ACME requires acceptTerms: true" -}}{{- end -}}
    {{- $acme = true -}}
  {{- end -}}
  {{- dict "enabled" $enabled "acme" $acme | toJson -}}
{{- end -}}

{{- define "bifroest.validateDataStorage" -}}
  {{- $values := .values -}}
  {{- if .source -}}
    {{- if .managedPVC -}}
      {{- fail "persistence.volumeSource requires persistence.enabled: false" -}}
    {{- end -}}
    {{- if ne (int $values.replicaCount) 1 -}}
      {{- fail "persistence.volumeSource requires replicaCount: 1" -}}
    {{- end -}}
    {{- if ne (len .source) 1 -}}
      {{- fail "persistence.volumeSource must contain exactly one volume source" -}}
    {{- end -}}
    {{- with .source.hostPath -}}
      {{- if not (trim (get $values.nodeSelector "kubernetes.io/hostname")) -}}
        {{- fail "persistence.volumeSource.hostPath requires nodeSelector.kubernetes.io/hostname" -}}
      {{- end -}}
      {{- $path := .path -}}
      {{- $absolute := "^/[^/]" -}}
      {{- if eq $values.os "windows" -}}
        {{- $path = replace "\\" "/" $path -}}
        {{- $absolute = "^[a-zA-Z]:/[^/]" -}}
      {{- end -}}
      {{- if or (not (regexMatch $absolute $path)) (ne $path (trim $path)) (regexMatch "(^|/)\\.\\.?(/|$)|[[:cntrl:]]" $path) -}}
        {{- fail "persistence.volumeSource.hostPath.path must be an absolute non-root directory path for the selected OS, without . or .. segments" -}}
      {{- end -}}
    {{- else with .source.persistentVolumeClaim -}}
      {{- if or (not .claimName) .readOnly -}}
        {{- fail "persistence.volumeSource.persistentVolumeClaim must name a writable claim" -}}
      {{- end -}}
    {{- else -}}
      {{- fail "persistence.volumeSource must specify hostPath or persistentVolumeClaim" -}}
    {{- end -}}
  {{- end -}}
  {{- if not .managedPVC -}}
    {{- range $values.extraVolumes -}}
      {{- if eq .name "data" -}}
        {{- fail "extraVolumes must not redefine data; use persistence.volumeSource" -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- define "bifroest.validate" -}}
  {{- if not (has .Values.os (list "linux" "windows")) -}}{{- fail "os must be linux or windows" -}}{{- end -}}
  {{- if and (hasKey .Values.nodeSelector "kubernetes.io/os") (ne (index .Values.nodeSelector "kubernetes.io/os") .Values.os) -}}
    {{- fail "nodeSelector kubernetes.io/os must match os" -}}
  {{- end -}}
  {{- range $name, $context := dict "podSecurityContext" .Values.podSecurityContext "securityContext" .Values.securityContext -}}
    {{- if eq $.Values.os "windows" -}}
      {{- range $field, $_ := $context -}}
        {{- if not (has $field (list "runAsNonRoot" "windowsOptions")) -}}
          {{- fail (printf "%s.%s is not compatible with Windows Pods" $name $field) -}}
        {{- end -}}
      {{- end -}}
      {{- if (default dict $context.windowsOptions).hostProcess -}}{{- fail "Windows HostProcess Pods are not supported by this chart" -}}{{- end -}}
    {{- else if hasKey $context "windowsOptions" -}}
      {{- fail (printf "%s.windowsOptions requires os: windows" $name) -}}
    {{- end -}}
  {{- end -}}
  {{- if and (eq .Values.os "windows") (eq .Values.image.repository "ghcr.io/engity-com/bifroest") (regexMatch "^extended($|-)" .Values.image.tag) -}}
    {{- fail "the Extended image is Linux-only; select a Generic image for Windows" -}}
  {{- end -}}
  {{- if or (and .Values.service.ssh.enabled (eq (int .Values.service.ssh.targetPort) (int .Values.monitoring.port))) (and .Values.service.http.enabled (eq (int .Values.service.http.targetPort) (int .Values.monitoring.port))) -}}
    {{- fail "Services must not expose the private monitoring port" -}}
  {{- end -}}
  {{- if and .Values.service.ssh.enabled .Values.service.http.enabled (eq (int .Values.service.ssh.targetPort) (int .Values.service.http.targetPort)) -}}
    {{- fail "SSH and HTTP target ports must differ" -}}
  {{- end -}}
  {{- $shared := default dict .Values.service.sharedLoadBalancer -}}
  {{- if $shared.enabled -}}
    {{- if not (and .Values.service.ssh.enabled .Values.service.http.enabled) -}}
      {{- fail "service.sharedLoadBalancer requires both service.ssh.enabled and service.http.enabled" -}}
    {{- end -}}
    {{- if .Values.ingress.enabled -}}
      {{- fail "service.sharedLoadBalancer cannot be combined with ingress.enabled; use direct HTTPS" -}}
    {{- end -}}
    {{- if eq (int .Values.service.ssh.port) (int .Values.service.http.port) -}}
      {{- fail "service.sharedLoadBalancer requires distinct SSH and HTTP Service ports" -}}
    {{- end -}}
    {{- if eq (include "bifroest.sharedLoadBalancerName" .) (printf "%s-headless" (include "bifroest.fullname" .)) -}}
      {{- fail "service.sharedLoadBalancer.name must not match the headless Service" -}}
    {{- end -}}
    {{- range $name := list "ssh" "http" -}}
      {{- $port := index $.Values.service $name -}}
      {{- if or (ne $port.type "ClusterIP") $port.annotations (ne $port.sessionAffinity "None") $port.loadBalancerSourceRanges $port.publishNotReadyAddresses -}}
        {{- fail (printf "service.sharedLoadBalancer replaces service.%s settings other than enabled, port and targetPort; move Service-wide settings to service.sharedLoadBalancer and reset the separate settings to their defaults" $name) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- if and .Values.monitoring.prometheusAnnotations .Values.networkPolicy.enabled (not .Values.networkPolicy.monitoringPeers) -}}
    {{- fail "Prometheus scraping requires networkPolicy.monitoringPeers for the scraper" -}}
  {{- end -}}

  {{- $source := include "bifroest.configurationSource" . -}}
  {{- if ne $source "inline" -}}
    {{- $name := include "bifroest.configurationName" . -}}
    {{- if or (gt (len $name) 253) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" $name)) -}}
      {{- fail "configuration reference must be secret:<name> or configMap:<name> with a valid Kubernetes object name" -}}
    {{- end -}}
  {{- else -}}
    {{- $config := include "bifroest.configuration" . | fromYaml -}}
    {{- if hasKey $config "Error" -}}
      {{- fail "configuration must contain a valid YAML object" -}}
    {{- end -}}
    {{- if hasKey $config "tlsChallenge" -}}{{- fail "configuration contains unknown field tlsChallenge" -}}{{- end -}}
    {{- if not $config.flows -}}
      {{- fail "configuration.flows is required" -}}
    {{- end -}}

    {{- $monitoring := default dict $config.monitoring -}}
    {{- if not $monitoring.enabled -}}
      {{- fail "enable configuration.monitoring for the private probes" -}}
    {{- end -}}
    {{- if ne (toJson $monitoring.addresses) (toJson (list (printf ":%v" .Values.monitoring.port))) -}}
      {{- fail "configuration.monitoring.addresses must match monitoring.port on all Pod interfaces" -}}
    {{- end -}}
    {{- $tls := include "bifroest.tlsSelection" (dict "config" $config "value" $monitoring.tls "present" (hasKey $monitoring "tls") "defaultWhenAbsent" false) | fromJson -}}
    {{- if and $tls.enabled (not $monitoring.domains) -}}{{- fail "monitoring.domains is required when TLS is configured" -}}{{- end -}}
    {{- if ne (eq .Values.monitoring.scheme "HTTPS") $tls.enabled -}}
      {{- fail "monitoring.scheme must match whether configuration.monitoring.tls is configured" -}}
    {{- end -}}

    {{- $ssh := default dict $config.ssh -}}
    {{- if and $shared.enabled (eq (toJson $ssh.enabled) "false") -}}
      {{- fail "service.sharedLoadBalancer requires configuration.ssh.enabled" -}}
    {{- end -}}
    {{- if and .Values.service.ssh.enabled (not (has (printf ":%v" .Values.service.ssh.targetPort) (default list $ssh.addresses))) -}}
      {{- fail "configuration.ssh.addresses must include the SSH Service targetPort on all Pod interfaces" -}}
    {{- end -}}

    {{- $http := default dict $config.http -}}
    {{- $httpMode := false -}}
    {{- if hasKey $http "enabled" -}}{{- $httpMode = $http.enabled -}}{{- end -}}
    {{- $httpEnabled := eq (toJson $httpMode) "true" -}}
    {{- $alpnOnly := eq (toJson $httpMode) (toJson "acmeTlsAlpnOnly") -}}
    {{- if not (or (kindIs "bool" $httpMode) $alpnOnly) -}}{{- fail "http.enabled must be false, true or acmeTlsAlpnOnly" -}}{{- end -}}
    {{- $httpListener := or $httpEnabled $alpnOnly -}}
    {{- $upstream := default dict $http.upstream -}}
    {{- $httpTls := include "bifroest.tlsSelection" (dict "config" $config "value" $http.tls "present" (hasKey $http "tls") "defaultWhenAbsent" true) | fromJson -}}
    {{- if and $alpnOnly (or (not $httpTls.acme) (ne (default "direct" $upstream.mode) "direct")) -}}{{- fail "acmeTlsAlpnOnly requires ACME-enabled TLS and direct upstream mode" -}}{{- end -}}
    {{- if and $httpListener (not $http.domains) -}}{{- fail "http.domains is required when the listener is enabled" -}}{{- end -}}
    {{- if and $httpEnabled (not $httpTls.enabled) (ne (default "direct" $upstream.mode) "reverseProxy") -}}
      {{- fail "HTTP requires tls unless http.upstream.mode is reverseProxy" -}}
    {{- end -}}
    {{- if and (eq $upstream.mode "reverseProxy") (not $upstream.trustedPeers) -}}
      {{- fail "reverseProxy requires explicit http.upstream.trustedPeers" -}}
    {{- end -}}
    {{- if and .Values.service.http.enabled (not $httpListener) -}}
      {{- fail "the HTTP Service requires http.enabled: true or acmeTlsAlpnOnly" -}}
    {{- end -}}
    {{- if and $shared.enabled (or (not $httpTls.enabled) (eq $upstream.mode "reverseProxy")) -}}
      {{- fail "service.sharedLoadBalancer requires direct HTTP TLS termination in Bifröst" -}}
    {{- end -}}
    {{- if and .Values.service.http.enabled (not (has (printf ":%v" .Values.service.http.targetPort) (default list $http.addresses))) -}}
      {{- fail "configuration.http.addresses must include the HTTP Service targetPort on all Pod interfaces" -}}
    {{- end -}}
    {{- if and .Values.ingress.enabled (or (not $httpEnabled) (ne $upstream.mode "reverseProxy")) -}}
      {{- fail "HTTP Ingress requires http.upstream.mode: reverseProxy" -}}
    {{- end -}}
    {{- $acme := or (and $httpListener $httpTls.acme) (and $monitoring.enabled $tls.acme) -}}
    {{- if $acme -}}
      {{- if not (and $httpListener $httpTls.enabled) -}}{{- fail "active ACME requires an HTTP TLS listener with enabled true or acmeTlsAlpnOnly" -}}{{- end -}}
      {{- if ne (int .Values.replicaCount) 1 -}}{{- fail "direct ACME requires replicaCount: 1; use external certificate Secrets for multiple Pods" -}}{{- end -}}
      {{- if .Values.ingress.enabled -}}{{- fail "HTTP Ingress cannot forward TLS-ALPN-01; use TLS passthrough or external certificates" -}}{{- end -}}
      {{- if not .Values.service.http.enabled -}}{{- fail "direct ACME requires the HTTP Service for TCP 443" -}}{{- end -}}
      {{- $target := int .Values.service.http.targetPort -}}
      {{- $publish := .Values.service.http.publishNotReadyAddresses -}}
      {{- if $shared.enabled -}}{{- $publish = $shared.publishNotReadyAddresses -}}{{- end -}}
      {{- if or (ne (int .Values.service.http.port) 443) (not $publish) -}}{{- fail "direct ACME requires Service port 443 and publishNotReadyAddresses" -}}{{- end -}}
      {{- if not (has (printf ":%v" $target) (default list $http.addresses)) -}}{{- fail "http.addresses must include the public TLS targetPort" -}}{{- end -}}
      {{- if and .Values.networkPolicy.enabled (not .Values.networkPolicy.httpPeers) -}}{{- fail "direct ACME requires networkPolicy.httpPeers for CA validation" -}}{{- end -}}
    {{- end -}}
  {{- end -}}

  {{- if .Values.ingress.enabled -}}
    {{- if not .Values.service.http.enabled -}}
      {{- fail "Ingress requires service.http.enabled" -}}
    {{- end -}}
    {{- if ne .Values.service.http.type "ClusterIP" -}}
      {{- fail "Ingress requires a private ClusterIP HTTP Service" -}}
    {{- end -}}
    {{- if not .Values.ingress.host -}}
      {{- fail "ingress.host is required" -}}
    {{- end -}}
    {{- if and .Values.networkPolicy.enabled (not .Values.networkPolicy.httpPeers) -}}
      {{- fail "Ingress requires networkPolicy.httpPeers for the controller" -}}
    {{- end -}}
  {{- end -}}

  {{- if and .Values.podDisruptionBudget.enabled (le (int .Values.replicaCount) (int .Values.podDisruptionBudget.minAvailable)) -}}
    {{- fail "podDisruptionBudget.minAvailable must be below replicaCount" -}}
  {{- end -}}
{{- end -}}
