package fs

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestMaxAllowPathsMatchesInterposerMaxPaths keeps Go's maxAllowPaths (and
// the interposerMaxPathFields budget derived from it) in sync with the C
// interposer's own #define MAX_PATHS. ProcessConfig's cap check (#10757
// thread 2) is only correct if this constant actually matches what
// libfence_fs.c enforces at runtime; a silent drift here would let
// ProcessConfig either wrongly reject valid configs or wrongly accept ones
// that still trip the interposer's real cap.
func TestMaxAllowPathsMatchesInterposerMaxPaths(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	m := regexp.MustCompile(`#define\s+MAX_PATHS\s+(\d+)`).FindStringSubmatch(string(source))
	if m == nil {
		t.Fatal("libfence_fs.c: MAX_PATHS #define not found")
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("parse MAX_PATHS value %q: %v", m[1], err)
	}
	if n != maxAllowPaths {
		t.Errorf("Go maxAllowPaths = %d, but libfence_fs.c MAX_PATHS = %d; keep them in sync", maxAllowPaths, n)
	}
}

func TestInterposerSourceCoversStatFamily(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`typedef\s+int\s+\(\*real_fstat_t\)\s*\(\s*int\s*,\s*struct\s+stat\s*\*\s*\)\s*;`,
		`static\s+real_fstat_t\s+real_fstat\s*;`,
		`int\s+fstat\s*\(\s*int\s+fd\s*,\s*struct\s+stat\s*\*\s*buf\s*\)`,
		`resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\)`,
		`typedef\s+int\s+\(\*real_stat64_t\)\s*\(\s*const\s+char\s*\*\s*,\s*struct\s+stat64\s*\*\s*\)\s*;`,
		`int\s+stat64\s*\(\s*const\s+char\s*\*\s*pathname\s*,\s*struct\s+stat64\s*\*\s*buf\s*\)`,
		`int\s+lstat64\s*\(\s*const\s+char\s*\*\s*pathname\s*,\s*struct\s+stat64\s*\*\s*buf\s*\)`,
		`int\s+fstat64\s*\(\s*int\s+fd\s*,\s*struct\s+stat64\s*\*\s*buf\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing stat-family coverage pattern %q", pattern)
		}
	}
}

func TestInterposerSourceFailsClosedOnEmptyAllowRWPayload(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatal(err)
	}
	pattern := `(?s)else if \(f\[0\] == '\*'\).*?if \(f\[1\] == '\\0'\).*?g_config\.deny_all = 1`
	if !regexp.MustCompile(pattern).Match(source) {
		t.Fatal("empty read-write allow payload must fail closed")
	}
}

func TestInterposerSourceCoversMetadataMutatorFamily(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`typedef\s+int\s+\(\*real_fchmod_t\)\s*\(\s*int\s*,\s*mode_t\s*\)\s*;`,
		`typedef\s+int\s+\(\*real_fchmodat_t\)\s*\(\s*int\s*,\s*const\s+char\s*\*\s*,\s*mode_t\s*,\s*int\s*\)\s*;`,
		`typedef\s+int\s+\(\*real_fchown_t\)\s*\(\s*int\s*,\s*uid_t\s*,\s*gid_t\s*\)\s*;`,
		`typedef\s+int\s+\(\*real_fchownat_t\)\s*\(\s*int\s*,\s*const\s+char\s*\*\s*,\s*uid_t\s*,\s*gid_t\s*,\s*int\s*\)\s*;`,
		`typedef\s+int\s+\(\*real_futimens_t\)\s*\(\s*int\s*,\s*const\s+struct\s+timespec\s+\*\s*\)\s*;`,
		`typedef\s+int\s+\(\*real_utimensat_t\)\s*\(\s*int\s*,\s*const\s+char\s*\*\s*,\s*const\s+struct\s+timespec\s+\*\s*,\s*int\s*\)\s*;`,
		`static\s+real_fchmod_t\s+real_fchmod\s*;`,
		`static\s+real_fchmodat_t\s+real_fchmodat\s*;`,
		`static\s+real_fchown_t\s+real_fchown\s*;`,
		`static\s+real_fchownat_t\s+real_fchownat\s*;`,
		`static\s+real_futimens_t\s+real_futimens\s*;`,
		`static\s+real_utimensat_t\s+real_utimensat\s*;`,
		`real_fchmod\s*=\s*\(real_fchmod_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"fchmod"\s*\)\s*;`,
		`real_fchmodat\s*=\s*\(real_fchmodat_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"fchmodat"\s*\)\s*;`,
		`real_fchown\s*=\s*\(real_fchown_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"fchown"\s*\)\s*;`,
		`real_fchownat\s*=\s*\(real_fchownat_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"fchownat"\s*\)\s*;`,
		`real_futimens\s*=\s*\(real_futimens_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"futimens"\s*\)\s*;`,
		`real_utimensat\s*=\s*\(real_utimensat_t\)dlsym\s*\(\s*RTLD_NEXT\s*,\s*"utimensat"\s*\)\s*;`,
		`int\s+fchmod\s*\(\s*int\s+fd\s*,\s*mode_t\s+mode\s*\)`,
		`int\s+fchmodat\s*\(\s*int\s+dirfd\s*,\s*const\s+char\s*\*\s*pathname\s*,\s*mode_t\s+mode\s*,\s*int\s+flags\s*\)`,
		`int\s+fchown\s*\(\s*int\s+fd\s*,\s*uid_t\s+owner\s*,\s*gid_t\s+group\s*\)`,
		`int\s+fchownat\s*\(\s*int\s+dirfd\s*,\s*const\s+char\s*\*\s*pathname\s*,\s*uid_t\s+owner\s*,\s*gid_t\s+group\s*,\s*int\s+flags\s*\)`,
		`int\s+futimens\s*\(\s*int\s+fd\s*,\s*const\s+struct\s+timespec\s+times\s*\[\s*2\s*\]\s*\)`,
		`int\s+utimensat\s*\(\s*int\s+dirfd\s*,\s*const\s+char\s*\*\s*pathname\s*,\s*const\s+struct\s+timespec\s+times\s*\[\s*2\s*\]\s*,\s*int\s+flags\s*\)`,
		`(?s)int\s+fchmod\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
		`(?s)int\s+fchown\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
		`(?s)int\s+futimens\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
		`(?s)int\s+fchmodat\s*\(.*?resolve_openat_path\s*\(\s*dirfd\s*,\s*pathname\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
		`(?s)int\s+fchownat\s*\(.*?resolve_openat_lstat_path\s*\(\s*dirfd\s*,\s*pathname\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
		`(?s)int\s+utimensat\s*\(.*?resolve_openat_lstat_path\s*\(\s*dirfd\s*,\s*pathname\s*,\s*resolved\s*\).*?check_path\s*\(\s*resolved\s*,\s*1\s*/\*\s*always write\s*\*/`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing metadata-mutator coverage pattern %q", pattern)
		}
	}
}

func TestInterposerSourceHandlesMetadataMutatorReviewRegressions(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`(?s)int\s+fchmod\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*fd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+fchown\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*fd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+futimens\s*\(.*?resolve_fd_path\s*\(\s*fd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*fd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+fchmodat\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real_fchmodat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*mode\s*,\s*flags\s*\)`,
		`(?s)int\s+fchownat\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real_fchownat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*owner\s*,\s*group\s*,\s*flags\s*\)`,
		`(?s)int\s+utimensat\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real_utimensat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*times\s*,\s*flags\s*\)`,
		`(?s)int\s+fchmodat\s*\(.*?resolve_fd_path\s*\(\s*dirfd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*dirfd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+fchownat\s*\(.*?resolve_fd_path\s*\(\s*dirfd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*dirfd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+utimensat\s*\(.*?resolve_fd_path\s*\(\s*dirfd\s*,\s*resolved\s*\)\s*!=\s*0.*?fcntl\s*\(\s*dirfd\s*,\s*F_GETFD\s*\)\s*==\s*-1\s*&&\s*errno\s*==\s*EBADF`,
		`(?s)int\s+fchmodat\s*\(.*?if\s*\(\s*pathname\[0\]\s*==\s*'\\0'\s*&&\s*\(\s*flags\s*&\s*AT_EMPTY_PATH\s*\)\s*\)\s*return\s+real_fchmodat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*mode\s*,\s*flags\s*\)\s*;`,
		`(?s)int\s+fchownat\s*\(.*?if\s*\(\s*pathname\[0\]\s*==\s*'\\0'\s*&&\s*\(\s*flags\s*&\s*AT_EMPTY_PATH\s*\)\s*\)\s*return\s+real_fchownat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*owner\s*,\s*group\s*,\s*flags\s*\)\s*;`,
		`(?s)int\s+utimensat\s*\(.*?if\s*\(\s*pathname\[0\]\s*==\s*'\\0'\s*&&\s*\(\s*flags\s*&\s*AT_EMPTY_PATH\s*\)\s*\)\s*return\s+real_utimensat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*times\s*,\s*flags\s*\)\s*;`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing metadata-mutator review regression pattern %q", pattern)
		}
	}
}

// TestInterposerSourceAllowsBaselineDeviceNodes asserts the interposer's
// check_path permits the standard character devices every program needs —
// /dev/null and /dev/tty read+write, /dev/zero read-only — regardless of the
// allow list, mirroring baselineDeviceRules in the Landlock ruleset. Without
// this the interposer restricts allow-listed device nodes to reads and denies
// the writes git and shells make to /dev/null constantly.
func TestInterposerSourceAllowsBaselineDeviceNodes(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		// /dev/null and /dev/tty are read+write (no !is_write guard).
		`(?s)strcmp\s*\(\s*resolved\s*,\s*"/dev/null"\s*\)\s*==\s*0\s*\|\|\s*strcmp\s*\(\s*resolved\s*,\s*"/dev/tty"\s*\)\s*==\s*0.*?return\s+0`,
		// /dev/zero, /dev/urandom and /dev/random are read-only (gated by !is_write).
		`(?s)strcmp\s*\(\s*resolved\s*,\s*"/dev/zero"\s*\)\s*==\s*0.*?strcmp\s*\(\s*resolved\s*,\s*"/dev/urandom"\s*\)\s*==\s*0.*?strcmp\s*\(\s*resolved\s*,\s*"/dev/random"\s*\)\s*==\s*0.*?!is_write.*?return\s+0`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing baseline device-node pattern %q", pattern)
		}
	}
}

func TestInterposerSourceHandlesStatAtNullAndATEmptyPathReporting(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`(?s)int\s+fstatat\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real_fstatat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*buf\s*,\s*flags\s*\)`,
		`(?s)int\s+__fxstatat\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real___fxstatat\s*\(\s*vers\s*,\s*dirfd\s*,\s*pathname\s*,\s*buf\s*,\s*flags\s*\)`,
		`(?s)int\s+statx\s*\(.*?if\s*\(\s*is_null_pathname\s*\(\s*pathname\s*\)\s*\).*?return\s+real_statx\s*\(\s*dirfd\s*,\s*pathname\s*,\s*flags\s*,\s*mask\s*,\s*statxbuf\s*\)`,
		`(?s)int\s+__fxstatat\s*\(.*?report_blocked\s*\(\s*\(\s*pathname\[0\]\s*==\s*'\\0'\s*&&\s*\(\s*flags\s*&\s*AT_EMPTY_PATH\s*\)\s*\)\s*\?\s*"\(fd\)"\s*:\s*pathname\s*,\s*"__fxstatat"`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing stat-at review regression pattern %q", pattern)
		}
	}
}

func TestInterposerSourceAvoidsUnsafeStat64FallbackCasts(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}

	unsafeFallback := regexp.MustCompile(`real_(stat|lstat|fstat)\s*\([^;]*\(\s*struct\s+stat\s*\*\s*\)\s*buf`)
	if match := unsafeFallback.FindString(string(source)); match != "" {
		t.Fatalf("libfence_fs.c has unsafe stat64 fallback cast %q", match)
	}
}

func TestInterposerSourceBypassesNonPathFileDescriptors(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`static\s+int\s+fd_target_is_path\s*\(\s*const\s+char\s*\*\s*resolved\s*\)`,
		`if\s*\(\s*!\s*fd_target_is_path\s*\(\s*resolved\s*\)\s*\)`,
		`if\s*\(\s*real_fstat\s*\)\s*return\s+real_fstat\s*\(\s*fd\s*,\s*buf\s*\)\s*;`,
		`if\s*\(\s*real_fstat64\s*\)\s*return\s+real_fstat64\s*\(\s*fd\s*,\s*buf\s*\)\s*;`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing non-path fd bypass pattern %q", pattern)
		}
	}
}

func TestInterposerSourceTreatsProcFSMagicTargetsAsNonPaths(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`strncmp\s*\(\s*resolved\s*,\s*"socket:\["\s*,\s*8\s*\)`,
		`strncmp\s*\(\s*resolved\s*,\s*"pipe:\["\s*,\s*6\s*\)`,
		`strncmp\s*\(\s*resolved\s*,\s*"anon_inode:\["\s*,\s*12\s*\)`,
		`strncmp\s*\(\s*resolved\s*,\s*"/memfd:"\s*,\s*7\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing procfs magic fd target guard pattern %q", pattern)
		}
	}
}

func TestInterposerSourceCoversProxyBridgeHooks(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`getenv\s*\(\s*"NOCKLOCK_PROXY_UNIX_SOCKET"\s*\)`,
		`getenv\s*\(\s*"NOCKLOCK_PROXY_TCP_ADDR"\s*\)`,
		`int\s+socket\s*\(\s*int\s+domain\s*,\s*int\s+type\s*,\s*int\s+protocol\s*\)`,
		`protocol\s*==\s*0\s*\|\|\s*protocol\s*==\s*IPPROTO_TCP`,
		`real_socket\s*\(\s*AF_UNIX\s*,\s*type\s*,\s*0\s*\)`,
		`bridge_bind_abstract_tag\s*\(\s*fd\s*\)`,
		`int\s+connect\s*\(\s*int\s+fd\s*,\s*const\s+struct\s+sockaddr\s+\*\s*addr\s*,\s*socklen_t\s+len\s*\)`,
		`report_blocked\s*\(\s*"\(network\)"\s*,\s*"connect"\s*,\s*"unexpected AF_INET/AF_INET6 proxy bridge target"\s*\)`,
		`int\s+setsockopt\s*\(\s*int\s+fd\s*,\s*int\s+level\s*,\s*int\s+optname\s*,\s*const\s+void\s+\*\s*optval\s*,\s*socklen_t\s+optlen\s*\)`,
		`bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
		`level\s*==\s*SOL_SOCKET\s*&&\s*optname\s*==\s*SO_ERROR`,
		`int\s+getsockname\s*\(\s*int\s+fd\s*,\s*struct\s+sockaddr\s+\*\s*addr\s*,\s*socklen_t\s+\*\s*len\s*\)`,
		`int\s+getpeername\s*\(\s*int\s+fd\s*,\s*struct\s+sockaddr\s+\*\s*addr\s*,\s*socklen_t\s+\*\s*len\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing proxy bridge pattern %q", pattern)
		}
	}
}

func TestInterposerSourceUsesStatelessProxyBridgeDescriptors(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`#define\s+BRIDGE_ABSTRACT_TAG\s+"nocklock-proxy-bridge:"`,
		`real_bind\s*\(\s*fd\s*,\s*\(const\s+struct\s+sockaddr\s+\*\)&un\s*,`,
		`real_getsockopt\s*\(\s*fd\s*,\s*SOL_SOCKET\s*,\s*SO_DOMAIN\s*,\s*&domain\s*,\s*&domain_len\s*\)`,
		`real_getsockname\s*\(\s*fd\s*,\s*\(struct\s+sockaddr\s+\*\)&un\s*,\s*&un_len\s*\)`,
		`bridge_name_has_tag\s*\(\s*&un\s*,\s*un_len\s*\)`,
		`(?s)static\s+int\s+bridge_dup_tagged_fd\s*\(.*?!g_config\.proxy_bridge_enabled.*?return\s+-1.*?real_fcntl\s*\(\s*fd\s*,\s*F_DUPFD_CLOEXEC\s*,\s*0\s*\).*?bridge_fd_tagged\s*\(\s*dupfd\s*\)`,
		`(?s)int\s+connect\s*\(.*?bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
		`(?s)int\s+setsockopt\s*\(.*?bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
		`(?s)int\s+getsockopt\s*\(.*?bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
		`(?s)int\s+getsockname\s*\(.*?bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
		`(?s)int\s+getpeername\s*\(.*?bridge_dup_tagged_fd\s*\(\s*fd\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing stateless proxy bridge descriptor pattern %q", pattern)
		}
	}

	for _, forbidden := range []string{
		`g_swapped_fd`,
		`g_swapped_fd_lock`,
		`bridge_fd_tracked`,
		`bridge_dup_result_locked`,
		`real_dup`,
		`int\s+dup\s*\(`,
		`int\s+dup2\s*\(`,
		`int\s+dup3\s*\(`,
		`int\s+fcntl\s*\(`,
		`int\s+close\s*\(`,
	} {
		if regexp.MustCompile(forbidden).MatchString(text) {
			t.Fatalf("libfence_fs.c still contains table-based proxy bridge pattern %q", forbidden)
		}
	}
}

func TestInterposerSourceBypassesATEmptyPathForNonPathFileDescriptors(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`(?s)int\s+fstatat\s*\(.*?if\s*\(\s*!\s*fd_target_is_path\s*\(\s*resolved\s*\)\s*\)\s*\{.*?return\s+real_fstatat\s*\(\s*dirfd\s*,\s*pathname\s*,\s*buf\s*,\s*flags\s*\)\s*;`,
		`(?s)int\s+__fxstatat\s*\(.*?if\s*\(\s*!\s*fd_target_is_path\s*\(\s*resolved\s*\)\s*\)\s*\{.*?return\s+real___fxstatat\s*\(\s*vers\s*,\s*dirfd\s*,\s*pathname\s*,\s*buf\s*,\s*flags\s*\)\s*;`,
		`(?s)int\s+statx\s*\(.*?if\s*\(\s*!\s*fd_target_is_path\s*\(\s*resolved\s*\)\s*\)\s*\{.*?return\s+real_statx\s*\(\s*dirfd\s*,\s*pathname\s*,\s*flags\s*,\s*mask\s*,\s*statxbuf\s*\)\s*;`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing AT_EMPTY_PATH non-path fd bypass pattern %q", pattern)
		}
	}
}

// TestInterposerSourceUsesResolvedPathForWriteFamily guards the #32 TOCTOU fix.
// Every write/mutate hook must hand the real syscall the canonical *resolved*
// path that check_path() authorized — never the caller's original pathname — so
// a symlink swap between the check and the real call cannot redirect the
// operation outside the fence. If any hook regresses to passing the original
// pathname, the matching `resolved` pattern below stops matching and this fails.
func TestInterposerSourceUsesResolvedPathForWriteFamily(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)

	for _, pattern := range []string{
		`return\s+real_open\s*\(\s*resolved\s*,\s*flags\s*,\s*mode\s*\)\s*;`,
		`return\s+real_openat\s*\(\s*dirfd\s*,\s*resolved\s*,\s*flags\s*,\s*mode\s*\)\s*;`,
		`return\s+real_fopen\s*\(\s*resolved\s*,\s*mode\s*\)\s*;`,
		`return\s+real_unlink\s*\(\s*resolved\s*\)\s*;`,
		`return\s+real_rename\s*\(\s*resolved_old\s*,\s*resolved_new\s*\)\s*;`,
		`return\s+real_mkdir\s*\(\s*resolved\s*,\s*mode\s*\)\s*;`,
		`return\s+real_rmdir\s*\(\s*resolved\s*\)\s*;`,
		`return\s+real_open64\s*\(\s*resolved\s*,\s*flags\s*,\s*mode\s*\)\s*;`,
		`return\s+real_openat64\s*\(\s*dirfd\s*,\s*resolved\s*,\s*flags\s*,\s*mode\s*\)\s*;`,
		`return\s+real_fopen64\s*\(\s*resolved\s*,\s*mode\s*\)\s*;`,
		`return\s+real_unlinkat\s*\(\s*dirfd\s*,\s*resolved\s*,\s*flags\s*\)\s*;`,
		`return\s+real_renameat\s*\(\s*olddirfd\s*,\s*resolved_old\s*,\s*newdirfd\s*,\s*resolved_new\s*\)\s*;`,
		`return\s+real_renameat2\s*\(\s*olddirfd\s*,\s*resolved_old\s*,\s*newdirfd\s*,\s*resolved_new\s*,\s*flags\s*\)\s*;`,
		`return\s+real_mkdirat\s*\(\s*dirfd\s*,\s*resolved\s*,\s*mode\s*\)\s*;`,
		// symlinkat: target is the link's CONTENTS (passed through unchanged); the
		// linkpath being created is the resolved one.
		`return\s+real_symlinkat\s*\(\s*target\s*,\s*newdirfd\s*,\s*resolved\s*\)\s*;`,
		`return\s+real_linkat\s*\(\s*olddirfd\s*,\s*resolved_old\s*,\s*newdirfd\s*,\s*resolved_new\s*,\s*flags\s*\)\s*;`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("libfence_fs.c missing TOCTOU-safe resolved-path call (regression of #32?): %q", pattern)
		}
	}
}

// TestInterposerSourceOwnSocketsAreCloseOnExec: the sockets the library opens
// for itself (the blocked-file report socket) and the descriptors it duplicates
// carry close-on-exec, so a program the agent starts while a report is in
// flight does not inherit them. The socket() hook keeps the caller's own type
// flags and is not one of them. The window is a few microseconds, so this is a
// source check rather than a racy runtime test.
func TestInterposerSourceOwnSocketsAreCloseOnExec(t *testing.T) {
	source, err := os.ReadFile("interposer/libfence_fs.c")
	if err != nil {
		t.Fatalf("read interposer source: %v", err)
	}
	text := string(source)
	calls := regexp.MustCompile(`\bsocket\s*\(\s*AF_[A-Z0-9]+\s*,([^,]*),`).FindAllStringSubmatch(text, -1)
	if len(calls) == 0 {
		t.Fatal("libfence_fs.c: no socket(AF_..., ...) call found; the report socket moved")
	}
	for _, call := range calls {
		if !strings.Contains(call[1], "SOCK_CLOEXEC") {
			t.Errorf("libfence_fs.c: %q opens a socket without SOCK_CLOEXEC", call[0])
		}
	}
	if regexp.MustCompile(`\bF_DUPFD\b|\bdup[23]?\s*\(`).MatchString(text) {
		t.Error("libfence_fs.c duplicates a descriptor without close-on-exec; use F_DUPFD_CLOEXEC")
	}
}
