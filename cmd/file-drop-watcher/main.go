// Command file-drop-watcher checks files in a drop folder against a rules file.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"file-drop-watcher/internal/check"
	"file-drop-watcher/internal/drop"
	"file-drop-watcher/internal/rules"
)

const version = "0.1.0"

const usage = `usage:
  file-drop-watcher scan  --dir D --rules R.json [--now RFC3339] [--log PATH]
  file-drop-watcher watch --dir D --rules R.json [--interval 5s]
  file-drop-watcher check --rules R.json FILE
  file-drop-watcher version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one command and returns the exit code.
func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(out, "file-drop-watcher "+version)
		return 0
	case "scan":
		return runScan(args[1:], out, errw)
	case "watch":
		return runWatch(args[1:], out, errw)
	case "check":
		return runCheck(args[1:], out, errw)
	}
	fmt.Fprintf(errw, "unknown command %q\n", args[0])
	fmt.Fprint(errw, usage)
	return 2
}

func newFlags(name string, errw io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	return fs
}

func runScan(args []string, out, errw io.Writer) int {
	fs := newFlags("scan", errw)
	dir := fs.String("dir", "", "drop folder")
	rulesPath := fs.String("rules", "", "rules file")
	nowText := fs.String("now", "", "current time, RFC 3339")
	logPath := fs.String("log", "", "alert log path (default DIR/alerts.log)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || *rulesPath == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	now := time.Now().UTC()
	if *nowText != "" {
		t, err := time.Parse(time.RFC3339, *nowText)
		if err != nil {
			fmt.Fprintf(errw, "error: bad --now: %v\n", err)
			return 2
		}
		now = t
	}
	r, err := rules.Load(*rulesPath)
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
		return 2
	}
	sum, err := drop.Scan(drop.Options{Dir: *dir, Rules: r, Now: now, LogPath: *logPath})
	fmt.Fprint(out, sum.String())
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
		return 2
	}
	return drop.ExitCode(sum)
}

func runWatch(args []string, out, errw io.Writer) int {
	fs := newFlags("watch", errw)
	dir := fs.String("dir", "", "drop folder")
	rulesPath := fs.String("rules", "", "rules file")
	interval := fs.Duration("interval", 5*time.Second, "poll interval")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || *rulesPath == "" || *interval <= 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	r, err := rules.Load(*rulesPath)
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	prev := map[string]drop.FileState{}
	for {
		sum, err := drop.Scan(drop.Options{Dir: *dir, Rules: r, Now: time.Now().UTC(), Prev: prev})
		if sum.Scanned+sum.Skipped > 0 {
			fmt.Fprint(out, sum.String())
		}
		if err != nil {
			fmt.Fprintf(errw, "error: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*interval):
		}
	}
}

func runCheck(args []string, out, errw io.Writer) int {
	fs := newFlags("check", errw)
	rulesPath := fs.String("rules", "", "rules file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *rulesPath == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	r, err := rules.Load(*rulesPath)
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
		return 2
	}
	res, err := check.File(r, fs.Arg(0), time.Now().UTC(), nil)
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
		return 2
	}
	if len(res.Failures) == 0 {
		fmt.Fprintln(out, "OK")
		return 0
	}
	for _, f := range res.Failures {
		fmt.Fprintf(out, "%s %s\n", f.Rule, f.Message)
	}
	return 1
}
