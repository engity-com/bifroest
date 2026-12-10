{{- $type := . -}}
{{- $result := $type.title -}}
{{- with $type.ref }}{{ $result = printf "[%s](%s)" $result . }}{{ end -}}
{{- if and (eq $type.title "Array") $type.args -}}
  {{- $result = printf "\\[\\]%s" (partial "bifroest/type.md" (index $type.args 0)) -}}
{{- else -}}
  {{- with $type.args -}}
    {{- $args := slice -}}
    {{- range . }}{{ $args = $args | append (partial "bifroest/type.md" .) }}{{ end -}}
    {{- $result = printf "%s&lt;%s&gt;" $result (delimit $args ", ") -}}
  {{- end -}}
{{- end -}}
{{- return $result -}}
