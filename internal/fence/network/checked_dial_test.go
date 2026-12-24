package network

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"
	"github.com/nocktechnologies/nocklock/internal/logging"
)

// scriptedNet stands in for DNS and the network: each lookup returns the next
// scripted answer, and each dial records the address and succeeds over a pipe,
// or fails with dialErrs[addr] when one is set.
type scriptedNet struct {
	mu       sync.Mutex
	answers  [][]string
	dialErrs map[string]error
	lookups  int
	dialed   []string
}

func (s *scriptedNet) resolve(_ context.Context, _ string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := s.answers[s.lookups]
	s.lookups++
	return answer, nil
}

func (s *scriptedNet) dial(_ context.Context, _, addr string) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, addr)
	dialErr := s.dialErrs[addr]
	s.mu.Unlock()
	if dialErr != nil {
		return nil, dialErr
	}
	client, server := net.Pipe()
	go func() { _ = server.Close() }()
	return client, nil
}

func (s *scriptedNet) dialedAddrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.dialed)
}

// dialStep is one dial to target.com:443: the DNS answer it sees and whether
// the dial must connect.
type dialStep struct {
	answer   []string
	wantDial string // "" means the dial is refused before any connection
}

// runDialSteps dials target.com:443 once per step through the proxy's dial
// path and returns the blocked rows the session wrote.
func runDialSteps(t *testing.T, cfg config.NetworkConfig, steps []dialStep) []logging.Event {
	t.Helper()
	logger, err := logging.NewLogger(filepath.Join(t.TempDir(), "events.db"), "")
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	cfg.Allow = []string{"target.com"}
	p := NewProxyServer(cfg, logger, "sess-checked-dial")
	fake := &scriptedNet{}
	for _, step := range steps {
		fake.answers = append(fake.answers, step.answer)
	}
	p.resolve = fake.resolve
	p.dialAddr = fake.dial

	var wantDialed []string
	for i, step := range steps {
		conn, err := p.dial(t.Context(), "tcp", "target.com:443")
		if step.wantDial == "" {
			if err == nil {
				conn.Close()
				t.Fatalf("dial %d with answer %v connected, want it refused", i+1, step.answer)
			}
			continue
		}
		if err != nil {
			t.Fatalf("dial %d with answer %v refused: %v", i+1, step.answer, err)
		}
		conn.Close()
		wantDialed = append(wantDialed, step.wantDial)
	}
	if got := fake.dialedAddrs(); !slices.Equal(got, wantDialed) {
		t.Fatalf("dialed addresses = %v, want %v", got, wantDialed)
	}

	blocked := true
	events, err := logger.Query(logging.QueryOptions{Blocked: &blocked, SessionID: stringPtr("sess-checked-dial")})
	if err != nil {
		t.Fatalf("query blocked rows: %v", err)
	}
	return events
}

func requireOneBlockedAddressRow(t *testing.T, events []logging.Event, ip string) {
	t.Helper()
	if len(events) != 1 {
		t.Fatalf("blocked rows = %d, want 1: %+v", len(events), events)
	}
	if events[0].EventType != logging.EventNetworkBlocked {
		t.Fatalf("event type = %s, want %s", events[0].EventType, logging.EventNetworkBlocked)
	}
	if want := "blocked_address host=target.com ip=" + ip; events[0].Detail != want {
		t.Fatalf("detail = %q, want %q", events[0].Detail, want)
	}
}

// An allowed site whose DNS answer changes keeps working, and each dial goes
// to the address that dial's own lookup returned.
func TestCheckedDialFollowsChangedPublicAnswer(t *testing.T) {
	events := runDialSteps(t, config.NetworkConfig{}, []dialStep{
		{answer: []string{"140.82.114.3"}, wantDial: "140.82.114.3:443"},
		{answer: []string{"140.82.114.4"}, wantDial: "140.82.114.4:443"},
		{answer: []string{"140.82.114.3"}, wantDial: "140.82.114.3:443"},
	})
	if len(events) != 0 {
		t.Fatalf("blocked rows = %d, want 0: %+v", len(events), events)
	}
}

// An allowed name that later resolves to a private address is refused with
// one blocked_address row; the earlier public dial still connected.
func TestCheckedDialRefusesChangeToPrivate(t *testing.T) {
	events := runDialSteps(t, config.NetworkConfig{}, []dialStep{
		{answer: []string{"140.82.114.3"}, wantDial: "140.82.114.3:443"},
		{answer: []string{"192.168.1.20"}},
	})
	requireOneBlockedAddressRow(t, events, "192.168.1.20")
}

// allow_private_ranges opens private ranges but never the metadata endpoint:
// the change to 169.254.169.254 is refused while a private answer connects.
func TestCheckedDialRefusesChangeToMetadataWithPrivateRanges(t *testing.T) {
	events := runDialSteps(t, config.NetworkConfig{AllowPrivateRanges: true}, []dialStep{
		{answer: []string{"140.82.114.3"}, wantDial: "140.82.114.3:443"},
		{answer: []string{"169.254.169.254"}},
		{answer: []string{"10.0.0.5"}, wantDial: "10.0.0.5:443"},
	})
	requireOneBlockedAddressRow(t, events, "169.254.169.254")
}

// A mixed answer is refused when any address is blocked, wherever it sits in
// the answer, and no address in it is dialed.
func TestCheckedDialRefusesMixedAnswer(t *testing.T) {
	cases := []struct {
		name   string
		answer []string
	}{
		{"private first", []string{"192.168.1.20", "140.82.114.3"}},
		{"private last", []string{"140.82.114.3", "140.82.114.4", "192.168.1.20"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := runDialSteps(t, config.NetworkConfig{}, []dialStep{{answer: tc.answer}})
			requireOneBlockedAddressRow(t, events, "192.168.1.20")
		})
	}
}

// A blocked_address row that cannot be written is reported to the run's
// failure handler, so the run fails; the dial is still refused.
func TestCheckedDialBlockedAddressWriteFailureIsReported(t *testing.T) {
	p, sink := newFailingAuditProxy(t, config.NetworkConfig{Allow: []string{"target.com"}})
	fake := &scriptedNet{answers: [][]string{{"192.168.1.20"}}}
	p.resolve = fake.resolve
	p.dialAddr = fake.dial
	if conn, err := p.dial(t.Context(), "tcp", "target.com:443"); err == nil {
		conn.Close()
		t.Fatal("dial to a private answer connected, want it refused")
	}
	if got := fake.dialedAddrs(); len(got) != 0 {
		t.Fatalf("dialed addresses = %v, want none", got)
	}
	if sink.count() != 1 {
		t.Fatalf("reported failures = %d, want 1", sink.count())
	}
}

// When every checked address fails to dial, the error wraps each dial's own
// error, and each address is dialed once.
func TestCheckedDialJoinsEveryDialError(t *testing.T) {
	errFirst := errors.New("first address refused")
	errSecond := errors.New("second address unreachable")
	p := NewProxyServer(config.NetworkConfig{Allow: []string{"target.com"}}, nil, "sess-checked-dial")
	fake := &scriptedNet{
		answers:  [][]string{{"140.82.114.3", "140.82.114.4"}},
		dialErrs: map[string]error{"140.82.114.3:443": errFirst, "140.82.114.4:443": errSecond},
	}
	p.resolve = fake.resolve
	p.dialAddr = fake.dial
	conn, err := p.dial(t.Context(), "tcp", "target.com:443")
	if err == nil {
		conn.Close()
		t.Fatal("dial with every address failing connected, want an error")
	}
	if !errors.Is(err, errFirst) || !errors.Is(err, errSecond) {
		t.Fatalf("error = %v, want it to wrap both dial errors", err)
	}
	if want := `NockLock: could not connect to "target.com": all resolved addresses failed`; !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("error = %q, want prefix %q", err, want)
	}
	if want := []string{"140.82.114.3:443", "140.82.114.4:443"}; !slices.Equal(fake.dialedAddrs(), want) {
		t.Fatalf("dialed addresses = %v, want %v", fake.dialedAddrs(), want)
	}
}

// A DNS answer with no address that parses as an IP is refused before any
// dial, with an error that names the host.
func TestCheckedDialRefusesAnswerWithNoUsableAddress(t *testing.T) {
	p := NewProxyServer(config.NetworkConfig{Allow: []string{"target.com"}}, nil, "sess-checked-dial")
	fake := &scriptedNet{answers: [][]string{{"fe80::1%eth0"}}}
	p.resolve = fake.resolve
	p.dialAddr = fake.dial
	conn, err := p.dial(t.Context(), "tcp", "target.com:443")
	if err == nil {
		conn.Close()
		t.Fatal("dial with no usable address connected, want an error")
	}
	if want := `NockLock: DNS answer for "target.com" holds no usable address`; err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
	if got := fake.dialedAddrs(); len(got) != 0 {
		t.Fatalf("dialed addresses = %v, want none", got)
	}
}
