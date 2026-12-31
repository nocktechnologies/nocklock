//go:build linux

package fs

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A packager who passes their own CFLAGS on the make command line still gets
// the version written into the library: the define stands in the recipe, not
// in CFLAGS, which the command line replaces. A linker that drops unused
// sections keeps it too, because the library exports the marker.
func TestInterposerMakefileKeepsVersionWithOwnCFLAGS(t *testing.T) {
	for _, tool := range []string{"gcc", "make"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable for the filesystem interposer: %v", tool, err)
		}
	}
	cases := []struct {
		name  string
		flags []string
	}{
		{"own CFLAGS", []string{"CFLAGS=-shared -fPIC -O1"}},
		{"section gc", []string{
			"CFLAGS=-shared -fPIC -O1 -ffunction-sections -fdata-sections",
			"LDFLAGS=-Wl,--gc-sections -ldl -lpthread",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "libfence_fs.so")
			args := append([]string{"-C", "interposer", "build",
				"CC=gcc", "VERSION=9.9.9", "TARGET=" + target}, tc.flags...)
			if out, err := exec.Command("make", args...).CombinedOutput(); err != nil {
				t.Fatalf("make: %v\n%s", err, out)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte("NOCKLOCK_FENCE_FS_VERSION=9.9.9\x00")) {
				t.Fatalf("library built with %q does not carry NOCKLOCK_FENCE_FS_VERSION=9.9.9", tc.flags)
			}
		})
	}
}
