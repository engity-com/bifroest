// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package windows

func defaultMachineScope(string) error {
	return unavailable("MSI database access requires native Windows")
}

func Inspect(string, string) error {
	return unavailable("MSI inspection requires native Windows")
}
