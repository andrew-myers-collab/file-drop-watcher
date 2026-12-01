// Package drop scans a drop folder, moves files and writes the alert log.
package drop

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"file-drop-watcher/internal/check"
	"file-drop-watcher/internal/rules"
)

// StableWait is the pause between the two stats in scan mode.
const StableWait = 200 * time.Millisecond

// FileState is the size and modification time used for the stable-size test.
type FileState struct {
	Size    int64
	ModTime time.Time
}

func (a FileState) same(b FileState) bool {
	return a.Size == b.Size && a.ModTime.Equal(b.ModTime)
}

// Options controls one pass.
type Options struct {
	Dir     string
	Rules   *rules.Rules
	Now     time.Time // used for the name rules and the log time
	LogPath string    // empty means Dir/alerts.log

	// Sleep waits between the two stats in scan mode. Nil means time.Sleep.
	Sleep func(time.Duration)

	// Prev selects watch mode when it is not nil. A file is stable when its
	// state equals the state in Prev. Scan refills Prev with the files it skipped.
	Prev map[string]FileState
}

// Summary holds the counts of one pass.
type Summary struct {
	Scanned     int
	Accepted    int
	Quarantined int
	Skipped     int
	Rules       map[string]int // rule ID to number of failures
}

// String formats the summary as printed by scan.
func (s Summary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "scanned %d, accepted %d, quarantined %d, skipped %d\n",
		s.Scanned, s.Accepted, s.Quarantined, s.Skipped)
	ids := make([]string, 0, len(s.Rules))
	for id := range s.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "%-7s  %d\n", id, s.Rules[id])
	}
	return b.String()
}

// ExitCode returns 0 when no file was quarantined and 1 otherwise.
func ExitCode(s Summary) int {
	if s.Quarantined > 0 {
		return 1
	}
	return 0
}

type logLine struct {
	Time    string `json:"time"`
	File    string `json:"file"`
	Action  string `json:"action"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

type sidecar struct {
	File     string          `json:"file"`
	SHA256   string          `json:"sha256"`
	Failures []check.Failure `json:"failures"`
}

// Scan runs one pass over the top-level files in o.Dir.
// It returns the summary and the first file error, if any. A file with an error is skipped.
func Scan(o Options) (Summary, error) {
	sum := Summary{Rules: map[string]int{}}
	accDir := filepath.Join(o.Dir, "accepted")
	quarDir := filepath.Join(o.Dir, "quarantine")
	for _, d := range []string{accDir, quarDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return sum, err
		}
	}
	logPath := o.LogPath
	if logPath == "" {
		logPath = filepath.Join(o.Dir, "alerts.log")
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return sum, err
	}
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return sum, err
	}
	defer logFile.Close()
	enc := json.NewEncoder(logFile)
	enc.SetEscapeHTML(false)
	stamp := o.Now.UTC().Format(time.RFC3339)
	writeLog := func(file, action, rule, msg string) error {
		return enc.Encode(logLine{stamp, file, action, rule, msg})
	}

	names, first, err := listFiles(o.Dir, logPath)
	if err != nil {
		return sum, err
	}
	stable := o.findStable(names, first)

	seen, err := hashDir(accDir)
	if err != nil {
		return sum, err
	}

	var firstErr error
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, name := range names {
		if !stable[name] {
			sum.Skipped++
			continue
		}
		src := filepath.Join(o.Dir, name)
		res, err := check.File(o.Rules, src, o.Now, seen)
		if err != nil {
			fail(err)
			sum.Skipped++
			continue
		}
		seen[res.SHA256] = true

		if len(res.Failures) == 0 {
			if _, err := move(src, accDir, name); err != nil {
				fail(err)
				sum.Skipped++
				continue
			}
			sum.Scanned++
			sum.Accepted++
			if err := writeLog(name, "accepted", "", "ok"); err != nil {
				fail(err)
			}
			continue
		}

		dst, err := move(src, quarDir, name)
		if err != nil {
			fail(err)
			sum.Skipped++
			continue
		}
		sum.Scanned++
		sum.Quarantined++
		sc := sidecar{File: name, SHA256: res.SHA256, Failures: res.Failures}
		if err := writeJSON(dst+".reason.json", sc); err != nil {
			fail(err)
		}
		for _, f := range res.Failures {
			sum.Rules[f.Rule]++
			if err := writeLog(name, "quarantined", f.Rule, f.Message); err != nil {
				fail(err)
			}
		}
	}
	return sum, firstErr
}

// findStable returns the names whose state did not change.
func (o Options) findStable(names []string, first map[string]FileState) map[string]bool {
	stable := map[string]bool{}
	if o.Prev != nil {
		prev := map[string]FileState{}
		for k, v := range o.Prev {
			prev[k] = v
		}
		clear(o.Prev)
		for _, n := range names {
			if p, ok := prev[n]; ok && p.same(first[n]) {
				stable[n] = true
			} else {
				o.Prev[n] = first[n]
			}
		}
		return stable
	}
	sleep := o.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	sleep(StableWait)
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(o.Dir, n))
		if err == nil && first[n].same(FileState{fi.Size(), fi.ModTime()}) {
			stable[n] = true
		}
	}
	return stable
}

// listFiles returns the sorted top-level regular file names and their states.
// It leaves out the log file.
func listFiles(dir, logPath string) ([]string, map[string]FileState, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	absLog, _ := filepath.Abs(logPath)
	var names []string
	states := map[string]FileState{}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if abs, _ := filepath.Abs(filepath.Join(dir, e.Name())); abs == absLog {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		names = append(names, e.Name())
		states[e.Name()] = FileState{fi.Size(), fi.ModTime()}
	}
	return names, states, nil
}

// hashDir returns the content hashes of the files in dir.
func hashDir(dir string) (map[string]bool, error) {
	seen := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		h, err := check.HashFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		seen[h] = true
	}
	return seen, nil
}

// uniqueName returns name, or name.1, name.2 and so on when the name is taken.
func uniqueName(dir, name string) string {
	p := name
	for i := 1; ; i++ {
		if _, err := os.Lstat(filepath.Join(dir, p)); os.IsNotExist(err) {
			return p
		}
		p = fmt.Sprintf("%s.%d", name, i)
	}
}

// move puts src in dir. It tries a rename, then a copy and remove.
func move(src, dir, name string) (string, error) {
	dst := filepath.Join(dir, uniqueName(dir, name))
	if err := os.Rename(src, dst); err == nil {
		return dst, nil
	}
	if err := copyFile(src, dst); err != nil {
		os.Remove(dst) // remove the partial copy
		return "", err
	}
	return dst, os.Remove(src)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
