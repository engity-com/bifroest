// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alecthomas/kingpin/v2"
	windowspackage "github.com/engity-com/bifroest/internal/build/windows"
)

func initWindowsInspection(_ context.Context, app *kingpin.Application) {
	var file string
	cmd := app.Command("inspect-msi", "Inspect an MSI natively without installation or displayed UI.")
	cmd.Arg("file", "MSI to inspect").Required().StringVar(&file)
	cmd.Action(func(*kingpin.ParseContext) error {
		work, err := os.MkdirTemp("", "bifroest-msi-inspect-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(work) }()
		target := filepath.Join(work, "package.msi")
		if err := copyMSIFile(file, target); err != nil {
			return err
		}
		if err := windowspackage.Inspect(target, ""); err != nil {
			return err
		}
		fmt.Println("MSI structure, artwork, wizard, PATH and scope/path checks passed (no installation).")
		return nil
	})
}
