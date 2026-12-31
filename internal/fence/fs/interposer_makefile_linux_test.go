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
// in CFLAGS, which the command line replaces.
func TestInterposerMakefileKeepsVersionWithOwnCFLAGS(t *testing.T) {
	for _, tool := range []string{"gcc", "make"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable for the filesystem interposer: %v", tool, err)
		}
	}
	target := filepath.Join(t.TempDir(), "libfence_fs.so")
	cmd := exec.Command("make", "-C", "interposer", "build",
		"VERSION=9.9.9", "TARGET="+target, "CFLAGS=-shared -fPIC -O1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make: %v\n%s", err, out)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("NOCKLOCK_FENCE_FS_VERSION=9.9.9\x00")) {
		t.Fatal("library built with own CFLAGS does not carry NOCKLOCK_FENCE_FS_VERSION=9.9.9")
	}
}
