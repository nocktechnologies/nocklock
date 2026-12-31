package fs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// IsSupported returns true when the shipped CLI can enforce its filesystem
// fence contract on the current OS. Linux uses Landlock with LD_PRELOAD event
// logging. macOS uses a kernel-enforced Seatbelt write-confinement profile with
// sensitive-path read/write denies.
func IsSupported() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "darwin"
}

// CheckSupported returns an error if the filesystem fence is not supported
// on the current operating system. The error message includes the current OS.
func CheckSupported() error {
	if IsSupported() {
		return nil
	}
	return fmt.Errorf(
		"filesystem fence is not supported on %s (supported: linux via Landlock and LD_PRELOAD; macOS via Seatbelt)",
		runtime.GOOS,
	)
}

// Environment variable names used to activate the userspace (LD_PRELOAD)
// filesystem fence in a child process. EnvFSAllowed is the SOLE policy source
// read by the interposer (libfence_fs.c getenv("NOCKLOCK_FS_ALLOWED")), so the
// wrap command must guarantee the fence's own value is the effective one — an
// inherited, attacker-controlled value sitting earlier in the child environment
// would otherwise win under glibc getenv (first-match) and neuter the fence.
const (
	EnvLDPreload = "LD_PRELOAD"
	EnvFSAllowed = "NOCKLOCK_FS_ALLOWED"
)

// FenceEvent represents a filesystem access event reported by the C library.
// Events are sent as newline-delimited JSON over the Unix domain socket.
type FenceEvent struct {
	Type      string `json:"type"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Reason    string `json:"reason"`
	Timestamp string `json:"timestamp"`
	// Collector-owned values are deliberately outside the JSON decoding surface.
	peer    connectionPeer
	hasPeer bool
}

// Fence manages the filesystem fence lifecycle, including the Unix domain
// socket used to receive events from the LD_PRELOAD interposer and the
// environment variables needed to activate interposition in child processes.
type Fence struct {
	Config     *FenceConfig
	SocketPath string
	LibPath    string // Path to compiled libfence_fs.so
	listener   net.Listener
	handler    atomic.Pointer[ReportHandler]
	reportsCut atomic.Bool
}

// drainLimit bounds how long Listen keeps reading reports after its context is
// cancelled. A drain normally ends as soon as the queue is empty. It reaches the
// limit when a process that outlives the child keeps reporting or holds a
// connection open, or when more reports wait than the log can write in that time.
const drainLimit = 5 * time.Second

// ReportsCut tells whether Listen stopped before it had read every report, so
// the log may miss a denied access. It is final once the Listen channel closes.
func (f *Fence) ReportsCut() bool {
	return f.reportsCut.Load()
}

// ReportHandler handles one denied-access report synchronously. While it runs,
// the interposer is still waiting for its ack (when Config.WaitForAck is set).
// Reports it handles are not delivered on the Listen channel.
type ReportHandler func(FenceEvent)

// SetReportHandler routes reports to h instead of the Listen channel. It may be
// called after Listen and before the child starts.
func (f *Fence) SetReportHandler(h ReportHandler) {
	f.handler.Store(&h)
}

// NewFence creates the Linux LD_PRELOAD filesystem-event listener with a Unix
// domain socket. macOS callers use the separate Seatbelt profile path instead.
// The caller must call Close when the fence is no longer needed to clean up the
// socket and temp directory.
func NewFence(cfg *FenceConfig, libPath string) (*Fence, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("LD_PRELOAD filesystem event listener is only available on linux; macOS uses Seatbelt profiles")
	}

	tmpDir, err := os.MkdirTemp("", "nocklock-fs-*")
	if err != nil {
		return nil, fmt.Errorf("cannot create temp dir for fence socket: %w", err)
	}

	socketPath := filepath.Join(tmpDir, "fence.sock")

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		// Clean up the temp dir on listen failure.
		os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("cannot listen on fence socket %s: %w", socketPath, err)
	}

	// Restrict socket permissions to owner-only, regardless of umask.
	if err := os.Chmod(socketPath, 0600); err != nil {
		listener.Close()
		os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("cannot set socket permissions: %w", err)
	}

	return &Fence{
		Config:     cfg,
		SocketPath: socketPath,
		LibPath:    libPath,
		listener:   listener,
	}, nil
}

// EnvVars returns the environment variables needed to activate the filesystem
// fence in a child process. The returned slice contains LD_PRELOAD pointing to
// the interposer library and NOCKLOCK_FS_ALLOWED with the serialized config.
func (f *Fence) EnvVars() []string {
	return []string{
		EnvLDPreload + "=" + f.LibPath,
		EnvFSAllowed + "=" + f.Config.Serialize(f.SocketPath),
	}
}

// Listen reads fence events from the Unix domain socket in background goroutines.
// It returns a channel that receives parsed FenceEvent values. When the provided
// context is cancelled, reports the socket already holds are still delivered (the
// child does not wait for them, so it may have exited first), for at most
// drainLimit; then the channel is closed. Closing the listener also ends it.
// A sync.WaitGroup ensures all connection handlers finish before the channel
// is closed, preventing send-on-closed-channel panics.
func (f *Fence) Listen(ctx context.Context) <-chan FenceEvent {
	return f.listen(ctx, captureConnectionPeer)
}

// listen keeps the capture seam local to one listener invocation. Capture runs
// before parsing but cannot hold the shared accept loop behind a slow procfs read.
func (f *Fence) listen(ctx context.Context, capture func(net.Conn) connectionPeer) <-chan FenceEvent {
	ch := make(chan FenceEvent, 64)
	var wg sync.WaitGroup

	// drain ends drainLimit after ctx does.
	drain, endDrain := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		time.AfterFunc(drainLimit, endDrain)
		// Wake a blocked Accept; the accept loop then empties the queue.
		if l, ok := f.listener.(interface{ SetDeadline(time.Time) error }); ok {
			_ = l.SetDeadline(time.Now())
		}
	}()

	// Accept connections and handle each in a separate goroutine.
	go func() {
		defer func() {
			f.listener.Close()
			wg.Wait()
			if drain.Err() != nil {
				f.reportsCut.Store(true)
			}
			endDrain()
			close(ch)
		}()
		serve := func(conn net.Conn) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				peer := capture(conn)
				f.handleConn(drain, conn, ch, peer)
			}()
		}
		for {
			conn, err := f.listener.Accept()
			if err == nil {
				serve(conn)
				continue
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break // Context cancelled: empty the queue below.
			}
			if !errors.Is(err, net.ErrClosed) {
				f.reportsCut.Store(true)
			}
			return
		}
		for drain.Err() == nil {
			waiting, err := connectionWaiting(f.listener)
			if err != nil {
				f.reportsCut.Store(true)
				return
			}
			if !waiting {
				return
			}
			conn, err := acceptWaiting(f.listener)
			if err != nil {
				f.reportsCut.Store(true)
				return
			}
			serve(conn)
		}
	}()

	return ch
}

// connectionWaiting tells, without blocking, whether the listener's accept queue
// holds a connection. An error means that it could not look.
func connectionWaiting(l net.Listener) (bool, error) {
	sc, ok := l.(syscall.Conn)
	if !ok {
		return false, fmt.Errorf("listener %T has no file descriptor to poll", l)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false, err
	}
	ready := 0
	var pollErr error
	err = raw.Control(func(fd uintptr) {
		for {
			ready, pollErr = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
			if pollErr != unix.EINTR {
				return
			}
		}
	})
	if err == nil {
		err = pollErr
	}
	return ready > 0, err
}

// acceptWaiting accepts one connection that connectionWaiting has seen. The
// deadline that woke the accept loop has passed, so it needs a new one.
func acceptWaiting(l net.Listener) (net.Conn, error) {
	if d, ok := l.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now().Add(drainLimit))
	}
	return l.Accept()
}

// handleConn reads newline-delimited JSON events from a single connection
// and sends parsed events to the channel until the connection ends or ctx is done.
func (f *Fence) handleConn(ctx context.Context, conn net.Conn, ch chan<- FenceEvent, peer connectionPeer) {
	defer conn.Close()
	// Wake a blocked read, or an ack write to a peer that never reads, when ctx is done.
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 16*1024)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var event FenceEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			// Skip malformed lines.
			continue
		}
		event.peer, event.hasPeer = peer, true
		if h := f.handler.Load(); h != nil {
			(*h)(event)
		} else {
			select {
			case ch <- event:
			case <-ctx.Done():
				return
			}
		}
		if f.Config.WaitForAck {
			_, _ = conn.Write([]byte{1})
		}
	}
	// scanner.Err() is intentionally not checked — connection close from child
	// exit produces an expected error. Protocol errors (oversized lines) are
	// bounded by the 16KB buffer limit above.
}

// Close stops listening and removes the socket directory.
func (f *Fence) Close() error {
	// Close the listener (safe to call multiple times on most implementations).
	listenerErr := f.listener.Close()

	// Remove the temp directory containing the socket.
	dir := filepath.Dir(f.SocketPath)
	removeErr := os.RemoveAll(dir)

	if listenerErr != nil {
		return fmt.Errorf("error closing listener: %w", listenerErr)
	}
	if removeErr != nil {
		return fmt.Errorf("error removing socket directory: %w", removeErr)
	}
	return nil
}
