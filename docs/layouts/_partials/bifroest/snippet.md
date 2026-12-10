{{- $file := .file -}}
{{- $result := "" -}}
{{- with resources.Get $file -}}
  {{- $result = .Content -}}
{{- else -}}
  {{- errorf "repository snippet %q was not mounted" $file -}}
{{- end -}}
{{- with .section -}}
  {{- $begin := printf "<!-- --8<-- [start:%s] -->" . -}}
  {{- $end := printf "<!-- --8<-- [end:%s] -->" . -}}
  {{- $parts := split $result $begin -}}
  {{- if ne (len $parts) 2 }}{{ errorf "%s: expected one snippet start marker for %s" $file . }}{{ else -}}
    {{- $parts = split (index $parts 1) $end -}}
    {{- if ne (len $parts) 2 }}{{ errorf "%s: expected one snippet end marker for %s" $file . }}{{ else }}{{ $result = index $parts 0 }}{{ end -}}
  {{- end -}}
{{- end -}}
{{- if .stripTitle }}{{ $result = replaceRE `(?m)^# [^\n]+\n` "" $result 1 }}{{ end -}}
{{- $result = replaceRE `(?m)^<!-- --8<--[^\n]*-->\n?` "" $result -}}
{{- return (strings.TrimSpace $result) -}}
