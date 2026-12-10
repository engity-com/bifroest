package sys

import (
	"slices"
	"testing"
)

func TestNativeArchitectureNamesRoundTrip(t *testing.T) {
	for _, entry := range []struct {
		name string
		arch Arch
	}{
		{"ppc64le", ArchPpc64le},
		{"s390x", ArchS390x},
	} {
		t.Run(entry.name, func(t *testing.T) {
			var arch Arch
			if err := arch.Set(entry.name); err != nil {
				t.Fatal(err)
			}
			if arch != entry.arch || arch.String() != entry.name || arch.Bare() != entry.name || arch.Oci() != entry.name {
				t.Fatal("architecture identity was not preserved", arch)
			}
			if !slices.Contains(AllArchVariants(), arch) {
				t.Fatal("native architecture is not registered")
			}
			text, err := arch.MarshalText()
			if err != nil {
				t.Fatal(err)
			}
			var restored Arch
			if err := restored.UnmarshalText(text); err != nil || restored != arch {
				t.Fatal(restored, err)
			}
		})
	}
}
