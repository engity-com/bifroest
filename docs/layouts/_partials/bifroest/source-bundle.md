{{- $bundle := .bundle -}}
{{- $platform := .platform -}}
{{- $result := "" -}}
{{- if eq $bundle.kind "prepared" -}}
  {{- $result = "**Prepared WebUI** reuses the supplied JavaScript/CSS. Its npm package inputs and licenses are included, but frontend build/test tools are not. Go rebuilds the backend, WASM and matching JavaScript runtime. Choose this for native distribution packaging or a custom binary without rebuilding the frontend.\n\n**Required toolchain (release pin):**\n\n" -}}
{{- else -}}
  {{- $result = "**Complete** rebuilds everything: frontend JavaScript/CSS, backend and Go/WASM. It includes the frontend dependencies and build tools. Choose this to modify or rebuild the WebUI.\n\n**Required toolchains (release pins):**\n\n" -}}
{{- end -}}
{{- $result = print $result (partial "bifroest/snippet.md" (dict "file" "repository/source-bundle.md" "section" "requirement-go")) "\n\n" -}}
{{- if eq $bundle.kind "complete" -}}
  {{- $result = print $result (partial "bifroest/snippet.md" (dict "file" "repository/source-bundle.md" "section" "requirement-bun")) "\n\n" -}}
{{- else -}}
  {{- $result = print $result "No Bun or Node/npm is needed. To use the distribution's Go instead of the release pin, follow [Distribution toolchains](#distribution-toolchains).\n\n" -}}
{{- end -}}
{{- $result = print $result (partial "bifroest/snippet.md" (dict "file" "repository/source-bundle.md" "section" "offline-tools")) "\n\n" -}}
{{- $result = print $result (printf "Download [the %s source bundle](%s). Find its expected hash in [the release's SHA-256 checksums](%s).\n\nSave this archive as `source.tar.zst` in an empty working directory and open a terminal there. Run each step separately, and stop if a command fails.\n\n" $bundle.kind $bundle.url $bundle.checksum_url) -}}
{{- $language := cond (eq $platform "windows") "powershell" "sh" -}}
{{- $download := printf "curl -fL '%s' -o source.tar.zst" $bundle.url -}}
{{- $hash := "sha256sum source.tar.zst" -}}
{{- $extract := "mkdir bifroest-source\ntar --zstd -xf source.tar.zst -C bifroest-source" -}}
{{- if eq $platform "windows" -}}
  {{- $download = printf "Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile source.tar.zst" $bundle.url -}}
  {{- $hash = "Get-FileHash source.tar.zst -Algorithm SHA256" -}}
  {{- $extract = "7z x source.tar.zst\n7z x source.tar -obifroest-source" -}}
{{- else if eq $platform "macos" -}}
  {{- $hash = "shasum -a 256 source.tar.zst" -}}
  {{- $extract = "zstd -d source.tar.zst\nmkdir bifroest-source\ntar -xf source.tar -C bifroest-source" -}}
{{- end -}}
{{- $result = print $result (printf "1. **Download** using the link above, or run:\n\n    ```%s\n    %s\n    ```\n\n2. **Check SHA-256:**\n\n    ```%s\n    %s\n    ```\n\n    Manually compare the displayed hash with the entry for `%s` in [the checksum file](%s). **Only continue if they match.**\n\n3. **Extract** into a new directory:\n\n    ```%s\n    %s\n    ```\n" $language $download $language $hash $bundle.name $bundle.checksum_url $language (replace $extract "\n" "\n    ")) -}}
{{- return $result -}}
