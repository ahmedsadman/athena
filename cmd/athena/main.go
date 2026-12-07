// Command athena is a single-user self-hosted secrets manager.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"athena/internal/app"
	"athena/internal/audit"
	"athena/internal/auth"
	"athena/internal/config"
	"athena/internal/crypto"
	"athena/internal/web"

	"golang.org/x/term"
)

var version = "dev"

const usage = "usage: athena <serve|keygen|set-password|disable-2fa|backup|version>"

// env is the process environment, injectable for tests.
type env struct {
	getenv         func(string) string
	stdin          io.Reader
	stdout, stderr io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], env{getenv: os.Getenv, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}))
}

func run(args []string, e env) int {
	if len(args) == 0 {
		fmt.Fprintln(e.stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(e.stdout, version)
	case "keygen":
		fmt.Fprintln(e.stdout, crypto.GenerateMasterKey())
		fmt.Fprintln(e.stderr, "Store this key offline. Losing it means losing every secret.")
	case "serve":
		err = serve(e)
	case "set-password":
		err = setPassword(e)
	case "disable-2fa":
		err = disable2FACmd(e)
	case "backup":
		if len(args) != 2 {
			fmt.Fprintln(e.stderr, "usage: athena backup <path>")
			return 2
		}
		err = backupCmd(e, args[1])
	default:
		fmt.Fprintln(e.stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "athena %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func openApp(e env) (*app.App, error) {
	cfg, err := config.Load(e.getenv)
	if err != nil {
		return nil, err
	}
	return app.Open(context.Background(), cfg, version)
}

func disable2FACmd(e env) error {
	a, err := openApp(e)
	if err != nil {
		return err
	}
	defer a.Close()
	changed, err := disable2FA(context.Background(), a)
	if err != nil {
		return err
	}
	if changed {
		fmt.Fprintln(e.stderr, "Two-factor authentication disabled.")
	} else {
		fmt.Fprintln(e.stderr, "Two-factor authentication is not enabled; nothing to do.")
	}
	return nil
}

func backupCmd(e env, dest string) error {
	a, err := openApp(e)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := runBackup(context.Background(), a, dest); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "Backup written to %s. It is encrypted at rest; keep your master key offline and separate.\n", dest)
	return nil
}

func serve(e env) error {
	if err := disableCoreDumps(); err != nil {
		log.Printf("warning: could not disable core dumps: %v", err)
	}
	a, err := openApp(e)
	if err != nil {
		return err
	}
	defer a.Close()
	h, err := web.NewFromApp(a)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              a.Cfg.Listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.ServerStarted,
		Meta: map[string]any{"version": version}}); err != nil {
		log.Printf("warning: audit %s failed: %v", audit.ServerStarted, err)
	}
	jobsCtx, cancelJobs := context.WithCancel(context.Background())
	jobsDone := make(chan struct{})
	go func() { defer close(jobsDone); a.RunJobs(jobsCtx) }()
	defer func() { cancelJobs(); <-jobsDone }() // runs before a.Close (LIFO)

	shutdownDone := make(chan error, 1)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(sctx)
	}()

	log.Printf("athena %s listening on %s (base URL %s)", version, a.Cfg.Listen, a.Cfg.BaseURL)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-shutdownDone
}

// maxPasswordInput bounds a password read from a non-terminal stdin.
const maxPasswordInput = 64 << 10

// readPassword prompts twice on a terminal, or reads one line otherwise.
func readPassword(e env) (string, error) {
	if f, ok := e.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		fmt.Fprint(e.stderr, "New admin password: ")
		first, err := term.ReadPassword(fd)
		fmt.Fprintln(e.stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(e.stderr, "Repeat password: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(e.stderr)
		if err != nil {
			return "", err
		}
		if string(first) != string(second) {
			return "", errors.New("passwords do not match")
		}
		return string(first), nil
	}
	line, err := bufio.NewReader(io.LimitReader(e.stdin, maxPasswordInput)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func setPassword(e env) error {
	a, err := openApp(e)
	if err != nil {
		return err
	}
	defer a.Close()
	pw, err := readPassword(e)
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	if err := auth.ValidatePassword(pw); err != nil {
		return err
	}
	ctx := context.Background()
	if err := a.Admin.SetPassword(ctx, pw); err != nil {
		return err
	}
	if err := a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.PasswordSet}); err != nil {
		fmt.Fprintf(e.stderr, "warning: audit %s failed: %v\n", audit.PasswordSet, err)
	}
	fmt.Fprintln(e.stderr, "Admin password set. All sessions have been logged out.")
	return nil
}
