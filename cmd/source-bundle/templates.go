package main

import "fmt"

// Derive bundle-only entry points from the frozen source inputs, never from
// live templates or an embedded copy compiled before the snapshot was frozen.
func addBundleBuildScripts(files []inputFile, modes map[string]uint32) ([]inputFile, error) {
	var scripts []inputFile
	for _, script := range []struct {
		name string
		mode uint32
	}{
		{"build.sh", 0755},
		{"build.cmd", 0644},
		{"build.ps1", 0644},
	} {
		template := "cmd/source-bundle/templates/" + script.name
		var source string
		for _, file := range files {
			if file.name == script.name {
				return nil, fmt.Errorf("bundle-only build script must not exist in the source root: %s", script.name)
			}
			if file.name == template {
				source = file.source
			}
		}
		if source == "" {
			return nil, fmt.Errorf("missing source bundle build template: %s", template)
		}
		scripts = append(scripts, inputFile{script.name, source})
		// Bundle executable intent must not depend on template or host modes.
		modes[script.name] = script.mode
	}
	return append(files, scripts...), nil
}
