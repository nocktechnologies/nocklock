package fs

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newDrainFence(t *testing.T) *Fence {
	t.Helper()
	// A short directory: macOS caps Unix socket paths at 104 bytes.
	dir, err := os.MkdirTemp("/tmp", "nldr-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "f.sock"))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return &Fence{Config: &FenceConfig{}, listener: ln}
}

func sendReport(t *testing.T, f *Fence) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", f.listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := conn.Write([]byte(`{"type":"fs","action":"blocked","path":"/x","operation":"open"}` + "\n")); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return conn
}

// collectReports counts reports until the Listen channel closes.
func collectReports(t *testing.T, ch <-chan FenceEvent) int {
	t.Helper()
	timeout := time.After(drainLimit + 10*time.Second)
	for n := 0; ; n++ {
		select {
		case _, ok := <-ch:
			if !ok {
				return n
			}
		case <-timeout:
			t.Fatalf("Listen channel still open after the drain limit; %d reports read", n)
		}
	}
}

// A child does not wait for its report to be read, so it can exit, and wrap can
// cancel the fence, while reports still sit in the socket's accept queue. The
// test puts the fence in that state directly instead of hoping for a busy
// machine: the reports are queued and the context is cancelled before the
// listener runs at all. Every one of them must still be delivered.
func TestListenDeliversReportsQueuedBeforeCancel(t *testing.T) {
	const reports = 40
	f := newDrainFence(t)
	for i := 0; i < reports; i++ {
		sendReport(t, f).Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if got := collectReports(t, f.Listen(ctx)); got != reports {
		t.Errorf("delivered %d of %d queued reports", got, reports)
	}
	if took := time.Since(start); took >= drainLimit {
		t.Errorf("drain took %v; it must end once the queue is empty, not at the %v limit", took, drainLimit)
	}
	if f.ReportsCut() {
		t.Error("ReportsCut is true after a complete drain")
	}
}

// A process that outlives the child can keep a connection open forever. The end
// of the run must not wait for it past drainLimit, and must say so.
func TestListenEndsAtDrainLimitWithOpenConnection(t *testing.T) {
	t.Parallel()
	f := newDrainFence(t)
	defer sendReport(t, f).Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := collectReports(t, f.Listen(ctx)); got != 1 {
		t.Errorf("delivered %d reports, want the 1 that was sent", got)
	}
	if !f.ReportsCut() {
		t.Error("ReportsCut is false after the drain limit cut a connection off")
	}
}

// With WaitForAck a peer that never reads its acks fills the socket buffer and
// blocks the ack write. The drain limit must end that write too.
func TestListenEndsAtDrainLimitWithUnreadAcks(t *testing.T) {
	t.Parallel()
	const reports = 20000 // Far more acks than a socket buffer holds.
	f := newDrainFence(t)
	f.Config.WaitForAck = true
	conn := sendReport(t, f)
	defer conn.Close()
	go func() {
		line := []byte(`{"type":"fs","action":"blocked","path":"/x","operation":"open"}` + "\n")
		for i := 1; i < reports; i++ {
			if _, err := conn.Write(line); err != nil {
				return // The listener gave up on this connection.
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := collectReports(t, f.Listen(ctx)); got == 0 || got >= reports {
		t.Errorf("delivered %d of %d reports; the unread acks should have blocked the rest", got, reports)
	}
	if !f.ReportsCut() {
		t.Error("ReportsCut is false after the drain limit cut a blocked ack off")
	}
}
