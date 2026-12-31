package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/nocktechnologies/nocklock/internal/version"
)

// fenceLibraryVersionMarker precedes the version text that libfence_fs.c
// carries (nocklock_fence_fs_version); a NUL ends it.
const fenceLibraryVersionMarker = "NOCKLOCK_FENCE_FS_VERSION="

// fenceLibraryReadLimit bounds how much of the library file is searched for
// the marker. The library is about 70 KiB; a larger file is searched only up
// to this limit.
const fenceLibraryReadLimit = 4 << 20

// fenceLibraryMaxVersionLen bounds the version text after the marker; a
// longer run without a NUL counts as a broken marker.
const fenceLibraryMaxVersionLen = 128

var (
	releaseVersionPattern      = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	fenceLibraryVersionPattern = regexp.MustCompile(`^[0-9A-Za-z.+_-]+$`)
)

// readFenceLibraryVersion returns the version the filesystem fence library at
// path was built with, read from the file without loading it. It returns ""
// when the file carries no version: a library from v1.2.1 or earlier, one
// built without a version, or a broken or cut marker.
func readFenceLibraryVersion(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, fenceLibraryReadLimit))
	if err != nil {
		return "", err
	}
	i := bytes.Index(data, []byte(fenceLibraryVersionMarker))
	if i < 0 {
		return "", nil
	}
	rest := data[i+len(fenceLibraryVersionMarker):]
	end := bytes.IndexByte(rest, 0)
	if end < 0 || end > fenceLibraryMaxVersionLen {
		return "", nil
	}
	v := string(rest[:end])
	if !fenceLibraryVersionPattern.MatchString(v) {
		return "", nil
	}
	return v, nil
}

// fenceLibraryVersionError is the verdict on a filesystem fence library of
// another version than this nocklock. problem is one sentence naming both
// versions, the library path and the fix; refuse reports whether wrap must
// stop, which it must when this nocklock is a release (exactly x.y.z). A
// development build only warns.
type fenceLibraryVersionError struct {
	problem string
	refuse  bool
}

func (e *fenceLibraryVersionError) Error() string { return e.problem }

// checkFenceLibraryVersion compares the version of the filesystem fence
// library at libPath with this nocklock's version. It returns nil when they
// match; an empty version never matches, not even an empty one.
func checkFenceLibraryVersion(libPath string) *fenceLibraryVersionError {
	return compareFenceLibraryVersion(libPath, version.Version)
}

func compareFenceLibraryVersion(libPath, nocklockVersion string) *fenceLibraryVersionError {
	libVersion, err := readFenceLibraryVersion(libPath)
	if err == nil && libVersion != "" && libVersion == nocklockVersion {
		return nil
	}
	var found string
	switch {
	case err != nil:
		found = fmt.Sprintf("cannot be read for its version (%v)", err)
	case libVersion == "":
		found = "carries no readable version (built by nocklock 1.2.1 or earlier, or without a version)"
	default:
		found = "is version " + libVersion
	}
	own := "is version " + nocklockVersion
	if nocklockVersion == "" {
		own = "carries no version"
	}
	return &fenceLibraryVersionError{
		problem: fmt.Sprintf("filesystem fence library %s %s, but this nocklock %s; replace it with the libfence_fs.so that came with this nocklock",
			libPath, found, own),
		refuse: releaseVersionPattern.MatchString(nocklockVersion),
	}
}
