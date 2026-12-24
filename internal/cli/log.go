package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/nocktechnologies/nocklock/internal/config"
	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/fence/secrets"
	"github.com/nocktechnologies/nocklock/internal/logging"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var logCmd = &cobra.Command{
	Use:   "log",
	Short: "View fence event log",
	Long:  "Query and display fence events from the local SQLite event log.",
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionFilter, _ := cmd.Flags().GetString("session")
		blockedOnly, _ := cmd.Flags().GetBool("blocked")
		sinceStr, _ := cmd.Flags().GetString("since")
		jsonOutput, _ := cmd.Flags().GetBool("json")
		showStats, _ := cmd.Flags().GetBool("stats")
		pruneStr, _ := cmd.Flags().GetString("prune")
		showAll, _ := cmd.Flags().GetBool("all")
		out := cmd.OutOrStdout()

		// Load config and resolve DB path.
		configPath, err := config.FindConfig()
		if err != nil {
			cmd.SilenceUsage = true
			return fmt.Errorf("no NockLock config found. Run 'nocklock init' first")
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			cmd.SilenceUsage = true
			return fmt.Errorf("failed to load config: %w", err)
		}

		dbPath, projectRoot, err := config.ResolveDBPath(cfg, configPath)
		if err != nil {
			cmd.SilenceUsage = true
			return err
		}

		// Report an absent log instead of creating one: this is a read-only
		// command. (Resolving the path does create the audit state DIRECTORY so
		// that every command agrees on where the chain is, but the database
		// itself is only ever created by wrap.)
		if _, statErr := os.Stat(dbPath); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				// With no log, no ID start names a session: the same rule
				// as below, over an empty set of recorded IDs.
				if pruneStr == "" {
					if _, err := resolveSessionFilter(sessionFilter, noSessionIDs); err != nil {
						cmd.SilenceUsage = true
						return err
					}
				}
				fmt.Fprintln(out, "No fence events recorded. Events will appear here once fences are active.")
				return nil
			}
			cmd.SilenceUsage = true
			return fmt.Errorf("cannot access event log: %w", statErr)
		}

		// --prune rewrites the chain_head and must re-sign it, so a prune of an
		// adopted log needs the signing key; a read-only listing does not (and
		// must not create a key). Open with signing only when pruning.
		var openOpts []logging.Option
		if pruneStr != "" {
			openOpts, err = signingLoggerOpts()
			if err != nil {
				cmd.SilenceUsage = true
				return fmt.Errorf("refusing to prune without signed audit: %w", err)
			}
		}
		logger, err := logging.NewLogger(dbPath, projectRoot, openOpts...)
		if err != nil {
			cmd.SilenceUsage = true
			return fmt.Errorf("failed to open event log: %w", err)
		}
		defer logger.Close()

		// Handle --prune: delete old events and exit.
		if pruneStr != "" {
			dur, err := parseDuration(pruneStr)
			if err != nil {
				return fmt.Errorf("invalid prune duration %q: %w", pruneStr, err)
			}
			n, err := logger.Prune(dur)
			if err != nil {
				return fmt.Errorf("failed to prune events: %w", err)
			}
			fmt.Fprintf(out, "Pruned %d event(s) older than %s\n", n, pruneStr)
			return nil
		}

		if sessionFilter, err = resolveSessionFilter(sessionFilter, logger.SessionIDsWithPrefix); err != nil {
			cmd.SilenceUsage = true
			return err
		}

		// Handle --stats: show aggregate statistics and exit.
		if showStats {
			s, err := logger.Stats(sessionFilter)
			if err != nil {
				return fmt.Errorf("failed to get stats: %w", err)
			}
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(s)
			}
			fmt.Fprintf(out, "Total events: %d\n", s.TotalEvents)
			fmt.Fprintf(out, "Sessions:     %d\n", s.SessionCount)
			fmt.Fprintf(out, "Blocked:      %d\n", s.BlockedCount)
			fmt.Fprintf(out, "Passed:       %d\n", s.PassedCount)
			if s.FirstEvent != nil {
				fmt.Fprintf(out, "First event:  %s\n", s.FirstEvent.Local().Format("2006-01-02 15:04:05"))
			}
			if s.LastEvent != nil {
				fmt.Fprintf(out, "Last event:   %s\n", s.LastEvent.Local().Format("2006-01-02 15:04:05"))
			}
			for cat, count := range s.ByCategory {
				fmt.Fprintf(out, "  %s: %d\n", cat, count)
			}
			return nil
		}

		// Build query options.
		opts := logging.QueryOptions{
			Limit:      1000, // generous default for display
			Descending: true, // newest first so we always see recent events
		}
		if sessionFilter != "" {
			opts.SessionID = &sessionFilter
		}
		if blockedOnly {
			b := true
			opts.Blocked = &b
		}
		if sinceStr != "" {
			dur, err := parseDuration(sinceStr)
			if err != nil {
				return fmt.Errorf("invalid since duration %q: %w", sinceStr, err)
			}
			since := time.Now().Add(-dur)
			opts.Since = &since
		}

		events, err := logger.Query(opts)
		if err != nil {
			return fmt.Errorf("failed to query events: %w", err)
		}

		if len(events) == 0 {
			fmt.Fprintln(out, "No fence events recorded. Events will appear here once fences are active.")
			return nil
		}

		// JSON output mode.
		if jsonOutput {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(events)
		}

		// Group events by session, most recent session first.
		type sessionGroup struct {
			events []logging.Event
		}
		sessionOrder := []string{}
		sessionMap := map[string]*sessionGroup{}
		for _, e := range events {
			sg, exists := sessionMap[e.SessionID]
			if !exists {
				sg = &sessionGroup{}
				sessionMap[e.SessionID] = sg
				sessionOrder = append(sessionOrder, e.SessionID)
			}
			sg.events = append(sg.events, e)
		}

		// The secret fence, with every name passed, names the blocked
		// variables that match secrets.block; nil leaves that part out.
		blockFence, err := secrets.NewFence(nil, cfg.Secrets.Block)
		if err != nil {
			blockFence = nil
		}

		totalBlocked := 0
		totalPassed := 0

		for _, sid := range sessionOrder {
			sg := sessionMap[sid]
			shortID := sid
			if len(shortID) > minSessionPrefix {
				shortID = shortID[:minSessionPrefix]
			}

			// Find start and end times.
			var startTime, endTime *time.Time
			for i := range sg.events {
				e := &sg.events[i]
				if e.EventType == logging.EventSessionStart && startTime == nil {
					t := e.Timestamp
					startTime = &t
				}
				if e.EventType == logging.EventSessionEnd {
					t := e.Timestamp
					endTime = &t
				}
			}

			// Session header.
			fmt.Fprintf(out, "Session %s", shortID)
			if startTime != nil {
				fmt.Fprintf(out, "  started %s", startTime.Local().Format("2006-01-02 15:04:05"))
			}
			if endTime != nil {
				fmt.Fprintf(out, "  ended %s", endTime.Local().Format("2006-01-02 15:04:05"))
			}
			if startTime != nil && endTime != nil {
				dur := endTime.Sub(*startTime)
				fmt.Fprintf(out, "  (%s)", formatDuration(dur))
			}
			fmt.Fprintln(out)

			// Display events. Unless --all, the secret_blocked rows that each
			// name one environment variable print as a single line, where the
			// first of them would have been.
			var envNames []string
			if !showAll {
				for _, e := range sg.events {
					if isEnvNameRow(e) {
						envNames = append(envNames, e.Detail)
					}
				}
			}
			envLinePrinted := false
			for _, e := range sg.events {
				switch {
				case len(envNames) == 0 || !isEnvNameRow(e):
					detail, ok := fileBlockedLine(e)
					if showAll || !ok {
						detail = sanitizeDetail(e.Detail)
					}
					fmt.Fprintf(out, "  %s: %s\n", e.EventType, detail)
				case !envLinePrinted:
					writeEnvBlockedLine(out, envNames, blockFence)
					envLinePrinted = true
				}
				if e.Blocked {
					totalBlocked++
				} else if e.EventType == logging.EventSecretPassed ||
					e.EventType == logging.EventFilePassed ||
					e.EventType == logging.EventNetworkPassed {
					totalPassed++
				}
			}
			fmt.Fprintln(out)
		}

		// Footer with totals.
		fmt.Fprintf(out, "Total: %d event(s) across %d session(s), %d blocked, %d passed\n",
			len(events), len(sessionOrder), totalBlocked, totalPassed)

		return nil
	},
}

func init() {
	addLogFlags(logCmd.Flags())
	rootCmd.AddCommand(logCmd)
}

// addLogFlags declares the log command's flags on fs.
func addLogFlags(fs *pflag.FlagSet) {
	fs.String("session", "", "filter by session ID")
	fs.Bool("blocked", false, "show only blocked events")
	fs.String("since", "", "show events since duration (e.g., 24h, 7d)")
	fs.Bool("json", false, "output as JSON")
	fs.Bool("stats", false, "show aggregate statistics only")
	fs.String("prune", "", "delete events older than duration (e.g., 30d)")
	fs.Bool("all", false, "list every event row, one line each")
}

// minSessionPrefix is the shortest --session value matched as the start of
// an ID: the listing prints this many characters of each session ID.
const minSessionPrefix = 8

// fullSessionIDLen is the length of a session ID as wrap writes it: a UUID in
// its hyphenated form. uuid.Validate also accepts braced, urn:uuid: and
// unhyphenated forms, which never name a recorded session.
const fullSessionIDLen = 36

// resolveSessionFilter turns a --session value into the full session ID it
// names. A value shorter than minSessionPrefix, or a full 36-character ID with
// no events, is returned unchanged and matches exactly, as before. Otherwise
// the value must be the start of exactly one of the session IDs idsWithPrefix returns.
func resolveSessionFilter(id string, idsWithPrefix func(string) ([]string, error)) (string, error) {
	if len(id) < minSessionPrefix {
		return id, nil
	}
	ids, err := idsWithPrefix(id)
	if err != nil {
		return "", err
	}
	switch {
	case slices.Contains(ids, id):
		return id, nil
	case len(ids) == 1:
		return ids[0], nil
	case len(ids) > 1:
		return "", fmt.Errorf("more than one session starts with %s; pass more of the ID:\n  %s", id, strings.Join(ids, "\n  "))
	}
	if len(id) == fullSessionIDLen && uuid.Validate(id) == nil {
		return id, nil
	}
	return "", fmt.Errorf("no session starts with %s; run 'nocklock log' to list sessions", id)
}

// noSessionIDs is the session ID lookup of a log that does not exist yet.
func noSessionIDs(string) ([]string, error) { return nil, nil }

// envNamePattern matches a plain environment variable name.
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// isEnvNameRow reports whether e is a secret_blocked row whose whole detail
// is an environment variable name, as wrap writes for each variable the
// secret fence keeps from the agent. Keychain denials and preflight scan
// results carry other details.
func isEnvNameRow(e logging.Event) bool {
	return e.EventType == logging.EventSecretBlocked && envNamePattern.MatchString(e.Detail)
}

// writeEnvBlockedLine prints one line for a session's blocked environment
// variable names, naming those that blockFence (a secret fence that passes
// every name, so only secrets.block removes one) blocks. With a nil
// blockFence the line gives only the count.
func writeEnvBlockedLine(out io.Writer, names []string, blockFence *secrets.Fence) {
	noun, them := "environment variables", "them"
	if len(names) == 1 {
		noun, them = "environment variable", "it"
	}
	line := fmt.Sprintf("  %s: %d %s kept from the agent", logging.EventSecretBlocked, len(names), noun)
	if blockFence != nil {
		env := make([]string, len(names))
		for i, name := range names {
			env[i] = name + "="
		}
		_, onBlock := blockFence.Filter(env)
		slices.Sort(onBlock)
		rest := len(names) - len(onBlock)
		switch {
		case len(onBlock) == 0 && rest == 1:
			line += "; it is not on your block list"
		case len(onBlock) == 0:
			line += "; none is on your block list"
		default:
			line += "; on your block list: " + strings.Join(onBlock, ", ")
			if rest == 1 {
				line += "; the other 1 is not on your block list"
			} else if rest > 1 {
				line += fmt.Sprintf("; the other %d are not on your block list", rest)
			}
		}
	}
	fmt.Fprintf(out, "%s (add --all to list %s)\n", line, them)
}

// parseDuration parses a Go duration string with additional support for "d" suffix (days).
func parseDuration(s string) (time.Duration, error) {
	// Check for day suffix.
	if strings.HasSuffix(s, "d") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(numStr)
		if err != nil {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		if days <= 0 || days > 3650 {
			return 0, fmt.Errorf("day duration must be between 1 and 3650, got %d", days)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// fileBlockedLine renders a file_blocked row whose detail is a Linux report
// envelope as "<path> (<operation>, <reason>) by <executable>". It leaves out
// an empty operation or reason, the brackets when both are empty, and the
// executable unless it was observed. ok is false for any other row. It is also
// false when the decoded path, operation, reason or executable path holds a
// rune unicode.IsPrint rejects (control, zero-width and non-ASCII space
// characters), or the path, operation or reason contains " by ", which could
// fake the executable part; those rows print raw.
func fileBlockedLine(e logging.Event) (string, bool) {
	if e.EventType != logging.EventFileBlocked {
		return "", false
	}
	d, ok := fsfence.DecodeReportDetail(e.Detail)
	if !ok {
		return "", false
	}
	notPrint := func(r rune) bool { return !unicode.IsPrint(r) }
	for _, v := range []string{d.Report.Path, d.Report.Operation, d.Report.Reason} {
		if strings.ContainsFunc(v, notPrint) || strings.Contains(v, " by ") {
			return "", false
		}
	}
	if strings.ContainsFunc(d.Peer.Executable.Path, notPrint) {
		return "", false
	}
	var why []string
	for _, v := range []string{d.Report.Operation, d.Report.Reason} {
		if v != "" {
			why = append(why, v)
		}
	}
	line := d.Report.Path
	if len(why) > 0 {
		line += " (" + strings.Join(why, ", ") + ")"
	}
	if exe := d.Peer.Executable; exe.Status == "observed" && exe.Path != "" {
		line += " by " + exe.Path
	}
	return line, true
}

// sanitizeDetail removes control characters that could spoof terminal output.
func sanitizeDetail(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\x1b' {
			b.WriteRune(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// formatDuration produces a human-readable duration string like "1h 23m 45s".
func formatDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60

	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}
