package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"
)

// writeFakeFenceLibrary writes a file shaped like a built library: filler
// bytes around the marker text the C source carries.
func writeFakeFenceLibrary(t *testing.T, dir string, body []byte) string {
	t.Helper()
	path := filepath.Join(dir, "libfence_fs.so")
	data := append([]byte("\x7fELF\x00\x01junk\x00"), body...)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func versionedBody(v string) []byte {
	return []byte(fenceLibraryVersionMarker + v + "\x00more\x00")
}

func TestReadFenceLibraryVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		want string
	}{
		{"release", versionedBody("1.2.2"), "1.2.2"},
		{"git describe", versionedBody("1.2.1-132-g4a57757-dirty"), "1.2.1-132-g4a57757-dirty"},
		{"candidate", versionedBody("0.0.0-candidate.4a577574e20cf31d3abce468b6c6f864d8992628"), "0.0.0-candidate.4a577574e20cf31d3abce468b6c6f864d8992628"},
		{"built without a version", versionedBody(""), ""},
		{"no marker (v1.2.1 and earlier)", []byte("plain library\x00"), ""},
		{"cut marker: the file ends inside the version", []byte(fenceLibraryVersionMarker + "1.2"), ""},
		{"cut marker: the file ends inside the marker", []byte(fenceLibraryVersionMarker[:10]), ""},
		{"broken marker: bytes that are no version", []byte(fenceLibraryVersionMarker + "1.2\n2\x00"), ""},
		{"broken marker: no end within the bound", []byte(fenceLibraryVersionMarker + strings.Repeat("1", fenceLibraryMaxVersionLen+1) + "\x00"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readFenceLibraryVersion(writeFakeFenceLibrary(t, t.TempDir(), tc.body))
			if err != nil || got != tc.want {
				t.Fatalf("readFenceLibraryVersion = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// The read stops at fenceLibraryReadLimit: a marker past it is not found.
func TestReadFenceLibraryVersionIsBounded(t *testing.T) {
	path := writeFakeFenceLibrary(t, t.TempDir(), append(make([]byte, fenceLibraryReadLimit), versionedBody("9.9.9")...))
	if got, err := readFenceLibraryVersion(path); err != nil || got != "" {
		t.Fatalf("marker past the read limit: got %q, %v; want no version", got, err)
	}
	// Control: the same marker inside the limit is found.
	path = writeFakeFenceLibrary(t, t.TempDir(), append(make([]byte, 1024), versionedBody("9.9.9")...))
	if got, err := readFenceLibraryVersion(path); err != nil || got != "9.9.9" {
		t.Fatalf("marker inside the read limit: got %q, %v; want 9.9.9", got, err)
	}
}

func TestCompareFenceLibraryVersion(t *testing.T) {
	const fix = "replace it with the libfence_fs.so that came with this nocklock"
	for _, tc := range []struct {
		name, lib, nocklock string
		wantProblem         []string // empty: no problem
		wantRefuse          bool
	}{
		{"same release", "9.9.9", "9.9.9", nil, false},
		{"same dev build", "1.2.1-3-gabc", "1.2.1-3-gabc", nil, false},
		{"other version, release", "9.9.8", "9.9.9", []string{"is version 9.9.8", "this nocklock is version 9.9.9"}, true},
		{"no version, release", "", "9.9.9", []string{"carries no readable version", "this nocklock is version 9.9.9"}, true},
		{"other version, dev", "9.9.8", "dev", []string{"is version 9.9.8", "this nocklock is version dev"}, false},
		{"no version, dev", "", "dev", []string{"carries no readable version"}, false},
		{"no version, 0.0.0-dev", "", "0.0.0-dev", []string{"carries no readable version"}, false},
		{"other version, git describe", "1.2.1", "1.2.1-3-gabc-dirty", []string{"is version 1.2.1"}, false},
		{"other version, candidate", "1.2.1", "0.0.0-candidate.abc", []string{"is version 1.2.1"}, false},
		{"v-prefixed nocklock is no release", "1.2.1", "v1.2.1", []string{"is version 1.2.1"}, false},
		{"no version, empty nocklock version", "", "", []string{"carries no readable version", "but this nocklock carries no version; replace it"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFakeFenceLibrary(t, t.TempDir(), versionedBody(tc.lib))
			verr := compareFenceLibraryVersion(path, tc.nocklock)
			if len(tc.wantProblem) == 0 {
				if verr != nil {
					t.Errorf("problem = %q, want none", verr.problem)
				}
				return
			}
			if verr == nil {
				t.Fatal("no problem reported")
			}
			problem := verr.problem
			if verr.refuse != tc.wantRefuse {
				t.Errorf("refuse = %v, want %v (problem %q)", verr.refuse, tc.wantRefuse, problem)
			}
			for _, want := range append(tc.wantProblem, path, fix) {
				if !strings.Contains(problem, want) {
					t.Errorf("problem %q does not contain %q", problem, want)
				}
			}
			if strings.ContainsAny(problem, "\n") || strings.Count(problem, "; ") != 1 {
				t.Errorf("problem is not one sentence: %q", problem)
			}
		})
	}
}

// A library that cannot be read counts as another version: a release refuses.
func TestCompareFenceLibraryVersionUnreadable(t *testing.T) {
	verr := compareFenceLibraryVersion(filepath.Join(t.TempDir(), "libfence_fs.so"), "9.9.9")
	if verr == nil || !verr.refuse || !strings.Contains(verr.problem, "cannot be read") {
		t.Fatalf("unreadable library: %+v, want a refusal", verr)
	}
}

// The resolver returns the first trusted library and the version is judged on
// it: a library of another version beside the binary is refused even when a
// later location holds one that fits. The control removes the one beside the
// binary and the later, fitting one is chosen and accepted.
func TestFenceLibraryVersionDoesNotFallThrough(t *testing.T) {
	root := t.TempDir()
	binDir, laterDir := filepath.Join(root, "bin"), filepath.Join(root, "later")
	for _, d := range []string{binDir, laterDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	beside := writeFakeFenceLibrary(t, binDir, versionedBody("9.9.8"))
	later := writeFakeFenceLibrary(t, laterDir, versionedBody("9.9.9"))
	// Only the two test locations exist; the host's fixed locations do not count.
	inspect := func(p string, _ []string) (string, error) {
		if !strings.HasPrefix(p, root+string(filepath.Separator)) {
			return "", os.ErrNotExist
		}
		if _, err := os.Stat(p); err != nil {
			return "", err
		}
		return p, nil
	}
	resolve := func() string {
		t.Helper()
		got, err := findTrustedLibFenceFS(filepath.Join(binDir, "nocklock"), filepath.Join(root, "project"), []string{later}, inspect)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := resolve(); got != beside {
		t.Fatalf("resolver chose %q, want the library beside the binary %q", got, beside)
	}
	if verr := compareFenceLibraryVersion(beside, "9.9.9"); verr == nil || !verr.refuse || !strings.Contains(verr.problem, beside) {
		t.Fatalf("library beside the binary at 9.9.8: %+v, want a refusal naming it", verr)
	}

	if err := os.Remove(beside); err != nil {
		t.Fatal(err)
	}
	if got := resolve(); got != later {
		t.Fatalf("control: resolver chose %q, want the later library %q", got, later)
	}
	if verr := compareFenceLibraryVersion(later, "9.9.9"); verr != nil {
		t.Fatalf("control: fitting library reported %q", verr.problem)
	}
}

func TestFilesystemDoctorCheckFenceLibraryVersion(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Filesystem.Root = "."
	cfg.Filesystem.LinuxEnforcement = "off"
	const problem = "filesystem fence library /x/libfence_fs.so is version 9.9.8, but this nocklock is version 9.9.9; replace it with the libfence_fs.so that came with this nocklock"
	caps := func(err error) doctorCapabilities {
		return doctorCapabilities{goos: "linux", fsBackend: func() error { return err }, landlockABI: func() (int, error) { return 9, nil }}
	}

	got := filesystemDoctorCheck(&cfg, caps(&fenceLibraryVersionError{problem: problem, refuse: true}))
	if got.Severity != doctorCritical || !strings.Contains(got.Message, "not protected") || !strings.Contains(got.Message, problem) {
		t.Errorf("release with another library: %+v, want critical naming the problem", got)
	}
	if !strings.Contains(got.Fix, "libfence_fs.so that came with this nocklock") || strings.Contains(got.Fix, "chmod") {
		t.Errorf("release with another library: fix %q does not fit the problem", got.Fix)
	}

	got = filesystemDoctorCheck(&cfg, caps(&fenceLibraryVersionError{problem: problem}))
	if got.Severity == doctorCritical || got.Status != "enforceable" || !strings.Contains(got.Message, problem) {
		t.Errorf("dev build with another library: %+v, want a non-critical check that names the problem", got)
	}

	// Control: a fitting library gives the plain verdict, and another backend
	// error keeps its own message and fix.
	if got := filesystemDoctorCheck(&cfg, caps(nil)); got.Severity == doctorCritical || strings.Contains(got.Message, "version") {
		t.Errorf("fitting library: %+v", got)
	}
	if got := filesystemDoctorCheck(&cfg, caps(errors.New("not found"))); got.Severity != doctorCritical || !strings.Contains(got.Fix, "chmod") {
		t.Errorf("missing library: %+v", got)
	}
}
