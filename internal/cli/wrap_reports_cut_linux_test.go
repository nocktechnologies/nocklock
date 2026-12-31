//go:build linux

package cli

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/logging"
)

const (
	holdReportArg = "nocklock-test-hold-report"
	reportsCutRow = logging.ReportsIncompleteDetail
)

var holderPID = regexp.MustCompile(`HOLDER_PID=(\d+)`)

// Run as the wrapped child with holdReportArg, the test binary connects to the
// fence's report socket and leaves the connection to a process that outlives it.
func init() {
	if len(os.Args) != 2 || os.Args[1] != holdReportArg {
		return
	}
	fail := func(err error) {
		if err != nil {
			os.Stderr.WriteString("hold report: " + err.Error() + "\n")
			os.Exit(9)
		}
	}
	socket := regexp.MustCompile(`/[^|:\n\x1f]*fence\.sock`).FindString(os.Getenv(fsfence.EnvFSAllowed))
	conn, err := net.Dial("unix", socket)
	fail(err)
	file, err := conn.(*net.UnixConn).File()
	fail(err)
	holder := exec.Command("/bin/sleep", "15")
	holder.ExtraFiles = []*os.File{file}
	fail(holder.Start())
	os.Stdout.WriteString("HOLDER_PID=" + strconv.Itoa(holder.Process.Pid) + "\n") // the test ends it
	os.Exit(0)
}

// A run whose reports were cut off says so in the signed log, before its
// session_end, and the log still verifies. A complete run has no such row. (The name matches
// the CI job that has a built binary.)
func TestWrapOwnConfigPresetRecordsReportsCut(t *testing.T) {
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		child []string
		cut   bool
	}{
		{"connection held open", []string{exe, holdReportArg}, true},
		{"complete run", []string{"/bin/true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolatedTestHome(t)
			repo, state := filepath.Join(home, "project"), filepath.Join(home, "state")
			for _, dir := range []string{repo, state} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("XDG_STATE_HOME", state)
			writeTestConfig(t, repo, "[filesystem]\nroot = \".\"\nlinux_enforcement = \"off\"\n\n[network]\nallow_all = true\n\n[syscall]\nenforcement = \"off\"\n")
			run := func(args ...string) string {
				t.Helper()
				cmd := exec.Command(bin, args...)
				cmd.Dir = repo
				out, err := cmd.CombinedOutput()
				// Ended here, also when the run failed: later the number could belong to another process.
				if m := holderPID.FindSubmatch(out); m != nil && args[0] == "wrap" {
					if pid, _ := strconv.Atoi(string(m[1])); pid > 0 {
						if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
							t.Errorf("end the process that held the connection: %v", err)
						}
					}
				}
				if err != nil {
					t.Fatalf("nocklock %v: %v\n%s", args, err, out)
				}
				return string(out)
			}
			out := run(append([]string{"wrap", "--"}, tc.child...)...)
			if tc.cut && !holderPID.MatchString(out) {
				t.Errorf("the child did not name the process that held the connection:\n%s", out)
			}
			if got := strings.Contains(out, "the record may be incomplete"); got != tc.cut {
				t.Errorf("warning printed = %v, want %v:\n%s", got, tc.cut, out)
			}
			if got := strings.Contains(out, "recorded no blocked file or site"); got == tc.cut {
				t.Errorf("\"no blocked\" line printed = %v, want %v:\n%s", got, !tc.cut, out)
			}

			logger, err := logging.NewLogger(resolvedAuditDB(t, repo), repo, mustSigningLoggerOpts(t)...)
			if err != nil {
				t.Fatalf("open event log: %v", err)
			}
			rows, err := logger.Query(logging.QueryOptions{ByID: true, Limit: 10000}) // one row per blocked variable, so the default 100 may not reach the end
			_ = logger.Close()
			if err != nil {
				t.Fatalf("query rows: %v", err)
			}
			var cutIDs, endIDs []int64
			for _, row := range rows {
				switch {
				case row.Detail == reportsCutRow:
					cutIDs = append(cutIDs, row.ID)
					if row.EventType != logging.EventFilePassed || row.Blocked {
						t.Errorf("cut row is %s blocked=%v, want file_passed, not blocked", row.EventType, row.Blocked)
					}
				case row.EventType == logging.EventSessionEnd:
					endIDs = append(endIDs, row.ID)
				}
			}
			if len(endIDs) != 1 {
				t.Fatalf("%d session_end rows, want 1", len(endIDs))
			}
			if tc.cut && (len(cutIDs) != 1 || cutIDs[0] >= endIDs[0]) {
				t.Errorf("cut rows %v, want one before session_end %v", cutIDs, endIDs)
			}
			if !tc.cut && len(cutIDs) != 0 {
				t.Errorf("complete run has cut rows %v", cutIDs)
			}
			if got := strings.Contains(run("log"), "file_passed: "+reportsCutRow+"\n"); got != tc.cut {
				t.Errorf("log lists the cut row = %v, want %v", got, tc.cut)
			}
			if got := strings.Contains(run("log", "--blocked"), "file_passed: "+reportsCutRow+"\n"); got != tc.cut {
				t.Errorf("log --blocked lists the cut row = %v, want %v", got, tc.cut)
			}
			run("verify", "--audit")
		})
	}
}
