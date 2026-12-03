// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package windows

func verifySignature(string, string) error {
	return unavailable("Authenticode verification requires native Windows")
}
