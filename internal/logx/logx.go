// Package logx is Twilight's logging system — one package every other
// package talks to. It writes every event to three places at once:
//
//   - the console window (INFO and above by default, so a double-clicked
//     twilight.exe always shows what it is doing),
//   - twilight.log in the data directory (everything, DEBUG and above —
//     this is the file to attach to a bug report; it survives the
//     "console flashed and vanished" case because it is written from the
//     first line of startup onward),
//   - an in-memory ring buffer that the web UI's Logs panel streams
//     through /api/logs, so connection data and failures are visible in
//     the browser without leaving the app.
//
// Levels: Debug (per-connection lines, WireGuard internals, probe
// ticks), Info (state changes, connections closing with their byte
// counts), Warn (failed requests, recoverable oddities), Error (lost
// tunnel, panics, unrecoverable failures). The WireGuard device itself
// is wired in by tunnel via a device.Logger whose Verbosef/Errorf call
// straight into this package, so handshake retries and bind errors land
// in the same timeline as everything else.
//
// The file rotates: past 4 MB the current log is renamed to
// twilight.log.old and a fresh file starts. Nothing is ever silently
// dropped — if the file cannot be opened, logging continues on the
// console and in the ring buffer.
package logx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Level is a log message severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO "
	case LevelWarn:
		return "WARN "
	default:
		return "ERROR"
	}
}

const (
	ringCapacity    = 1500    // lines kept for /api/logs
	maxFileBytes    = 4 << 20 // rotate twilight.log past 4 MB
	fileTimeLayout  = "2006-01-02 15:04:05.000"
	shortTimeLayout = "15:04:05"
)

var (
	mu         sync.Mutex
	file       *os.File
	filePath   string
	fileSize   int64
	consoleMin = LevelInfo // console verbosity; raised by --debug
	ring       []ringLine
	nextSeq    int64
	startedAt  time.Time
)

type ringLine struct {
	seq  int64
	text string
}

// Init prepares the sinks. dataDir may be empty (console + ring only):
// otherwise twilight.log inside it is opened, with any oversized
// previous log rotated aside first. Safe to call once at startup.
func Init(dataDir string) {
	mu.Lock()
	startedAt = time.Now()
	var (
		path string
		size int64
		ok   bool
	)
	if dataDir != "" {
		path = filepath.Join(dataDir, "twilight.log")
		if st, err := os.Stat(path); err == nil && st.Size() > maxFileBytes {
			_ = os.Rename(path, path+".old") // one generation kept
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "logx: cannot open %s (%v) — logging to console only\n", path, err)
		} else {
			file, filePath = f, path
			if st, err := f.Stat(); err == nil {
				fileSize = st.Size()
			}
			path, size, ok = filePath, fileSize, true
		}
	}
	mu.Unlock()
	if ok {
		Infof("log: twilight.log opened (%d bytes already on disk)", size)
	}
}

// Path returns the log file location ("" when file logging is off).
func Path() string {
	mu.Lock()
	defer mu.Unlock()
	return filePath
}

// Close flushes and closes the log file.
func Close() {
	mu.Lock()
	defer mu.Unlock()
	if file != nil {
		file.Sync()
		file.Close()
		file, filePath = nil, ""
	}
}

// SetConsoleDebug raises the console to DEBUG verbosity (--debug flag).
func SetConsoleDebug() {
	mu.Lock()
	consoleMin = LevelDebug
	mu.Unlock()
}

func Debugf(format string, args ...any) { emit(LevelDebug, false, format, args...) }
func Infof(format string, args ...any)  { emit(LevelInfo, false, format, args...) }
func Warnf(format string, args ...any)  { emit(LevelWarn, false, format, args...) }
func Errorf(format string, args ...any) { emit(LevelError, false, format, args...) }

// Verbosef routes WireGuard device internals (called by tunnel's
// device.Logger) at DEBUG severity, tagged for readability.
func Verbosef(format string, args ...any) { emit(LevelDebug, true, format, args...) }

// emit is the single write path: format, then fan out to ring, file and
// console. Multi-line messages keep their layout in the file but collapse
// to one line in the ring and console.
func emit(level Level, wgTag bool, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if msg == "" {
		return
	}
	if wgTag {
		msg = "wg: " + msg
	}
	now := time.Now()

	mu.Lock()
	defer mu.Unlock()

	// Ring: compact single line, capped, monotonically numbered.
	nextSeq++
	compact := strings.ReplaceAll(strings.TrimRight(msg, "\n"), "\n", " | ")
	ring = append(ring, ringLine{seq: nextSeq, text: now.Format(fileTimeLayout) + " " + level.String() + " " + compact})
	if len(ring) > ringCapacity {
		ring = ring[len(ring)-ringCapacity:]
	}

	// File: full fidelity (multi-line kept), rotated by size.
	if file != nil {
		var b strings.Builder
		b.WriteString(now.Format(fileTimeLayout))
		b.WriteString(" ")
		b.WriteString(level.String())
		b.WriteString(" ")
		b.WriteString(strings.TrimRight(msg, "\n"))
		if !strings.HasSuffix(msg, "\n") {
			b.WriteString("\n")
		}
		line := b.String()
		if n, err := file.WriteString(line); err == nil {
			fileSize += int64(n)
		}
		if fileSize >= maxFileBytes {
			file.Sync()
			file.Close()
			_ = os.Rename(filePath, filePath+".old")
			if nf, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				file, fileSize = nf, 0
			} else {
				file, filePath = nil, ""
				errorfNoLock("log: rotation failed (%v) — file logging stopped", err)
			}
		}
	}

	// Console: live view for the double-click window.
	if level >= consoleMin {
		fmt.Fprintf(os.Stdout, "%s %s %s\n", now.Format(shortTimeLayout), level.String(), strings.ReplaceAll(msg, "\n", " | "))
	}
}

// errorfNoLock prints an error to the console while the emit lock is
// held (used by the rotation path).
func errorfNoLock(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(os.Stdout, "%s ERROR %s\n", time.Now().Format(shortTimeLayout), msg)
}

// Since returns every buffered line with seq greater than after, plus the
// newest seq (call again with that value to fetch only new lines).
func Since(after int64) (lines []string, newest int64) {
	mu.Lock()
	defer mu.Unlock()
	newest = nextSeq
	for _, l := range ring {
		if l.seq > after {
			lines = append(lines, l.text)
		}
	}
	return
}

// Recent returns the last n buffered lines (newest last).
func Recent(n int) []string {
	mu.Lock()
	defer mu.Unlock()
	if n <= 0 || n > len(ring) {
		n = len(ring)
	}
	out := make([]string, 0, n)
	for _, l := range ring[len(ring)-n:] {
		out = append(out, l.text)
	}
	return out
}

// Uptime is how long ago Init ran (diagnostics header in /api/logs).
func Uptime() time.Duration {
	mu.Lock()
	defer mu.Unlock()
	return time.Since(startedAt)
}

// HumanBytes renders a byte count compactly ("812 B", "15.3 KB",
// "2.1 MB") for logs and status lines.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
