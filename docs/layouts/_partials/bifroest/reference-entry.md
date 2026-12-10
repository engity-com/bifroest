{{- $p := .params -}}
{{- $name := $p.name -}}
{{- $id := printf "%s%s-%s" ($p.idPrefix | default "") $p.kind (replace $name "*" "any") -}}
{{- $label := $name -}}
{{- if eq $p.kind "flag" }}{{ $label = printf "--%s" $name }}{{ end -}}
{{- $heading := int ($p.heading | default 3) -}}
{{- /* Blank lines keep the heading in Goldmark's outline within the HTML row. */ -}}
{{- printf "\n<div class=\"bifroest-reference-signature\">\n\n%s `%s` {#%s .bifroest-reference-title}\n\n" (strings.Repeat $heading "#") $label $id -}}
{{- $type := dict "title" ($p.type | default "") "ref" ($p.typeRef | default "") -}}
{{- with $p.typeJSON }}{{ $type = transform.Unmarshal (dict "format" "json") . }}{{ end -}}
{{- with $type.title }}: {{ partial "bifroest/type.md" $type }}{{ end -}}
{{- with $p.aliases }}{{ range split . "," }}{{ printf " · `%s%s`" (cond (eq (len .) 1) "-" "--") . }}{{ end }}{{ end -}}
{{- if $p.required }} · **Required**{{ end -}}
{{- if $p.optional }} · **Optional**{{ end -}}
{{- with $p.requirement }}
  {{- if eq (printf "%T" .) "string" }} · [Requirement](#{{ . }}){{ else }} · **Requirement**{{ end -}}
{{- end -}}
{{- with $p.templateContext }}
  {{- $context := $p.templateTitle | default "context" -}}
  {{- $icon := partial "bifroest/icon.html" (dict "name" "material-file-replace-outline" "label" (printf "Templated with %s" $context) "hint" "templated") -}}
  {{- printf " [%s](/reference/templating/index.md) [%s](%s)" $icon $context . -}}
{{- end -}}
{{- $block := "" -}}
{{- if isset $p "defaultJSON" -}}
  {{- $default := transform.Unmarshal (dict "format" "json") $p.defaultJSON -}}
  {{- $json := jsonify $default -}}
  {{- if gt (len $json) 30 -}}
    {{- $block = printf "```json\n%s\n```\n\n" $json -}}
    {{- printf " = <span aria-hidden=\"true\">↵</span><span class=\"visually-hidden\">see the code block below</span>" -}}
  {{- else -}}
    {{- /* A Markdown code span keeps Goldmark from smartening literal JSON. */ -}}
    {{- $delimiter := "`" -}}
    {{- range findRE "`+" $json -}}
      {{- if ge (len .) (len $delimiter) -}}
        {{- $delimiter = strings.Repeat (add (len .) 1) "`" -}}
      {{- end -}}
    {{- end -}}
    {{- printf " = %s %s %s" $delimiter $json $delimiter -}}
  {{- end -}}
{{- end -}}
{{- printf "\n\n</div>\n\n%s" $block -}}
