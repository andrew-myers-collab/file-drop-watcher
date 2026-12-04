// Command file-drop-watcher checks files in a drop folder against a rules file.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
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
                          [--recursive] [--webhook URL] [--webhook-timeout 5s]
  file-drop-watcher watch --dir D --rules R.json [--interval 5s]
                          [--recursive] [--webhook URL] [--webhook-timeout 5s]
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

// passFlags holds the flags that scan and watch share.
type passFlags struct {
	recursive      *bool
	webhookURL     *string
	webhookTimeout *time.Duration
}

func addPassFlags(fs *flag.FlagSet) passFlags {
	return passFlags{
		recursive:      fs.Bool("recursive", false, "also scan sub-folders"),
		webhookURL:     fs.String("webhook", "", "http or https URL that gets a POST when a file is quarantined"),
		webhookTimeout: fs.Duration("webhook-timeout", drop.DefaultWebhookTimeout, "webhook timeout"),
	}
}

// webhook returns the webhook settings, or nil when --webhook is not set.
// The secret comes from FDW_WEBHOOK_SECRET.
func (p passFlags) webhook() (*drop.Webhook, error) {
	if *p.webhookURL == "" {
		return nil, nil
	}
	u, err := url.Parse(*p.webhookURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--webhook must be an http or https URL")
	}
	if *p.webhookTimeout <= 0 {
		return nil, fmt.Errorf("--webhook-timeout must be more than 0")
	}
	return &drop.Webhook{URL: *p.webhookURL, Timeout: *p.webhookTimeout, Secret: os.Getenv("FDW_WEBHOOK_SECRET")}, nil
}

func runScan(args []string, out, errw io.Writer) int {
	fs := newFlags("scan", errw)
	dir := fs.String("dir", "", "drop folder")
	rulesPath := fs.String("rules", "", "rules file")
	nowText := fs.String("now", "", "current time, RFC 3339")
	logPath := fs.String("log", "", "alert log path (default DIR/alerts.log)")
	pf := addPassFlags(fs)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || *rulesPath == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	hook, err := pf.webhook()
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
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
	sum, err := drop.Scan(drop.Options{Dir: *dir, Rules: r, Now: now, LogPath: *logPath,
		Recursive: *pf.recursive, Webhook: hook, Errw: errw})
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
	pf := addPassFlags(fs)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || *rulesPath == "" || *interval <= 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	hook, err := pf.webhook()
	if err != nil {
		fmt.Fprintf(errw, "error: %v\n", err)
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
		sum, err := drop.Scan(drop.Options{Dir: *dir, Rules: r, Now: time.Now().UTC(), Prev: prev,
			Recursive: *pf.recursive, Webhook: hook, Errw: errw})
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
