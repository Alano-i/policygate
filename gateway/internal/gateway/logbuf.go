package gateway

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultLogRingCapacity = 2000
	maxLogTailLimit        = 500
)

// LogEntry represents a single structured log line collected by gateway-ctl.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Source    string `json:"source"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// LogBuffer is a thread-safe fixed-capacity ring buffer with secret redaction and SSE pub/sub.
type LogBuffer struct {
	mu           sync.RWMutex
	cap          int
	entries      []LogEntry
	head         int
	count        int
	secrets      []string
	nextSub      int
	subs         map[int]chan LogEntry
	fixedSecrets int
}

var (
	tsKeyPattern  = regexp.MustCompile(`tskey-[a-zA-Z0-9_-]+`)
	bearerPattern = regexp.MustCompile(`(?i)(Bearer\s+)([^\s"',;]+)`)
	jsonSecretRe  = regexp.MustCompile(`(?i)("(?:auth_key|secret|password|token|authorization|private_key|uuid)"\s*:\s*")([^"]+)(")`)
	kvSecretRe    = regexp.MustCompile(`(?i)(\b(?:auth_key|secret|password|token|uuid)=)([^\s,&]+)`)
	ansiEscapeRe  = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
)

func NewLogBuffer(capacity int, secrets ...string) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogRingCapacity
	}
	cleanSecrets := make([]string, 0, len(secrets))
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s != "" {
			cleanSecrets = append(cleanSecrets, s)
		}
	}
	return &LogBuffer{
		cap:          capacity,
		entries:      make([]LogEntry, capacity),
		secrets:      cleanSecrets,
		fixedSecrets: len(cleanSecrets),
		subs:         make(map[int]chan LogEntry),
	}
}

// rotateSecrets retains control tokens and only the active and preceding child secrets.
func (b *LogBuffer) rotateSecrets(active, previous string, extra ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := append(b.secrets[:b.fixedSecrets:b.fixedSecrets], active, previous)
	for _, s := range extra {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			next = append(next, trimmed)
		}
	}
	b.secrets = next
}

// Redact removes ANSI codes and masks configured secrets plus generic Bearer/token patterns.
func (b *LogBuffer) Redact(msg string) string {
	b.mu.RLock()
	secrets := append([]string(nil), b.secrets...)
	b.mu.RUnlock()
	return redactText(msg, secrets)
}

// Build one matcher per validation request. Prefer longer credentials when
// two share a prefix, including credentials shared with the active child.
func (b *LogBuffer) scopedRedactor(scoped []string) func(string) string {
	b.mu.RLock()
	scoped = append(scoped, b.secrets...)
	b.mu.RUnlock()
	sort.Slice(scoped, func(i, j int) bool { return len(scoped[i]) > len(scoped[j]) })
	pairs := make([]string, 0, 2*len(scoped))
	for _, sec := range scoped {
		if sec != "" {
			pairs = append(pairs, sec, "***")
		}
	}
	matcher := strings.NewReplacer(pairs...)
	return func(msg string) string {
		return redactText(matcher.Replace(ansiEscapeRe.ReplaceAllString(msg, "")), nil)
	}
}

func redactText(msg string, secrets []string) string {
	out := ansiEscapeRe.ReplaceAllString(msg, "")
	for _, sec := range secrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "***")
		}
	}
	out = tsKeyPattern.ReplaceAllString(out, "***")
	out = bearerPattern.ReplaceAllString(out, "${1}***")
	out = jsonSecretRe.ReplaceAllString(out, "${1}***${3}")
	out = kvSecretRe.ReplaceAllString(out, "${1}***")
	return out
}

// Append adds a new redacted entry to the ring buffer and broadcasts to live SSE subscribers.
func (b *LogBuffer) Append(source, level, message string) {
	cleaned := strings.TrimSpace(message)
	if cleaned == "" {
		return
	}
	normLevel := normalizeLogLevel(level, cleaned)
	normSource := strings.ToLower(strings.TrimSpace(source))
	if normSource == "" {
		normSource = "agent"
	}

	b.mu.Lock()
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    normSource,
		Level:     normLevel,
		Message:   redactText(cleaned, b.secrets),
	}
	idx := (b.head + b.count) % b.cap
	if b.count < b.cap {
		b.entries[idx] = entry
		b.count++
	} else {
		b.entries[b.head] = entry
		b.head = (b.head + 1) % b.cap
	}
	for _, ch := range b.subs {
		select {
		case ch <- entry:
		default:
			// Drop for slow subscriber rather than blocking the producer.
		}
	}
	b.mu.Unlock()
}

// Query returns up to `tail` (capped at 500) matching entries in chronological order.
func (b *LogBuffer) Query(source, level string, tail int) []LogEntry {
	if tail <= 0 {
		tail = 100
	}
	if tail > maxLogTailLimit {
		tail = maxLogTailLimit
	}
	normSource := strings.ToLower(strings.TrimSpace(source))
	normLevel := strings.ToLower(strings.TrimSpace(level))

	b.mu.RLock()
	matched := make([]LogEntry, 0, minInt(b.count, tail))
	for i := 0; i < b.count; i++ {
		e := b.entries[(b.head+i)%b.cap]
		if entryMatchesFilter(e, normSource, normLevel) {
			matched = append(matched, e)
		}
	}
	b.mu.RUnlock()

	if len(matched) > tail {
		matched = matched[len(matched)-tail:]
	}
	return matched
}

// Subscribe creates a buffered channel receiving future LogEntry events.
func (b *LogBuffer) Subscribe() (<-chan LogEntry, func()) {
	ch := make(chan LogEntry, 128)
	b.mu.Lock()
	id := b.nextSub
	b.nextSub++
	b.subs[id] = ch
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		if existing, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(existing)
		}
		b.mu.Unlock()
	}
	return ch, cancel
}

func entryMatchesFilter(e LogEntry, source, level string) bool {
	if source != "" && source != "all" {
		if source == "failover" {
			lower := strings.ToLower(e.Message)
			if !strings.Contains(lower, "failover") &&
				!strings.Contains(lower, "rollback") &&
				!strings.Contains(lower, "urltest") &&
				!strings.Contains(lower, "switch") &&
				!strings.Contains(lower, "node down") &&
				!strings.Contains(lower, "node up") {
				return false
			}
		} else if e.Source != source {
			return false
		}
	}
	if level != "" && level != "all" {
		if logLevelRank(e.Level) < logLevelRank(level) {
			return false
		}
	}
	return true
}

func normalizeLogLevel(explicit, message string) string {
	lvl := strings.ToLower(strings.TrimSpace(explicit))
	switch lvl {
	case "debug", "trace":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "fatal", "panic":
		return "error"
	}

	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "fatal") || strings.Contains(lower, "error") || strings.Contains(lower, "panic"):
		return "error"
	case strings.Contains(lower, "warn"):
		return "warn"
	case strings.Contains(lower, "debug") || strings.Contains(lower, "trace"):
		return "debug"
	default:
		return "info"
	}
}

func logLevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return 10
	case "info":
		return 20
	case "warn", "warning":
		return 30
	case "error", "fatal":
		return 40
	default:
		return 0
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
