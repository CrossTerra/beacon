package localstate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/revieworigin"
)

const proxy = "http://127.0.0.1:" + revieworigin.ReviewPort
const tailscaleAppCLI = "Applications/Tailscale.app/Contents/MacOS/Tailscale"

type TailCommand func(context.Context, ...string) ([]byte, error)

func Tailscale(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return tailscaleCommand(ctx, runtime.GOOS, "/"+tailscaleAppCLI, args...).Output()
}

func tailscaleCommand(ctx context.Context, platform, systemCLI string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "tailscale", args...)
	if platform != "darwin" || !errors.Is(cmd.Err, exec.ErrNotFound) {
		return cmd
	}
	if path, err := exec.LookPath(systemCLI); err == nil {
		return exec.CommandContext(ctx, path, args...)
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		if path, err := exec.LookPath(filepath.Join(home, tailscaleAppCLI)); err == nil {
			return exec.CommandContext(ctx, path, args...)
		}
	}
	return cmd
}

func TailOrigin(ctx context.Context, run TailCommand) (revieworigin.Origin, error) {
	if run == nil {
		run = Tailscale
	}
	b, err := run(ctx, "status", "--json")
	if err != nil {
		msg := "could not read Tailscale status; install and connect Tailscale first"
		if runtime.GOOS == "darwin" {
			msg += " (use tailscale on PATH, /" + tailscaleAppCLI + ", or ~/" + tailscaleAppCLI + ")"
		}
		return revieworigin.Origin{}, errors.New(msg)
	}
	var s struct {
		BackendState string
		Self         struct {
			DNSName string
			UserID  uint64
			Tags    []string
		}
		User map[string]struct{ LoginName string }
	}
	if json.Unmarshal(b, &s) != nil || s.BackendState != "Running" || s.Self.UserID == 0 || len(s.Self.Tags) != 0 {
		return revieworigin.Origin{}, errors.New("Tailscale must be connected as a user, not a tagged machine")
	}
	return revieworigin.ParseOrigin("https://"+strings.TrimSuffix(s.Self.DNSName, "."), s.User[strconv.FormatUint(s.Self.UserID, 10)].LoginName)
}

type serveStatus struct {
	TCP map[string]struct {
		HTTPS      bool
		TCPForward string
	}
	Web map[string]struct {
		Handlers map[string]struct{ Proxy, Path, Text string }
	}
	AllowFunnel map[string]bool
	Foreground  map[string]*serveStatus
}

func readServe(ctx context.Context, run TailCommand) (serveStatus, error) {
	var s serveStatus
	b, err := run(ctx, "serve", "status", "--json")
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, ErrServeUnreadable
	}
	return s, nil
}

var ErrServeUnreadable = errors.New("could not read Tailscale Serve configuration")

func (s serveStatus) ready(o revieworigin.Origin) (bool, error) {
	host := o.Host() + ":443"
	if s.AllowFunnel[host] {
		return false, errors.New("Tailscale Funnel is on for this origin; disable it first")
	}
	for _, fg := range s.Foreground {
		if fg != nil {
			if _, mapped := fg.Web[host]; mapped {
				return false, errors.New("a foreground Tailscale Serve session uses the Beacon origin; stop it first")
			}
		}
	}
	for route, web := range s.Web {
		if s.AllowFunnel[route] {
			for _, h := range web.Handlers {
				if strings.TrimSuffix(h.Proxy, "/") == proxy {
					return false, errors.New("Tailscale Funnel exposes the Beacon listener; disable it first")
				}
			}
		}
	}
	head, bound := s.TCP["443"]
	web, mapped := s.Web[host]
	if !bound && !mapped {
		return false, nil
	}
	root, ok := web.Handlers["/"]
	if !head.HTTPS || head.TCPForward != "" || !ok || strings.TrimSuffix(root.Proxy, "/") != proxy || root.Path != "" || root.Text != "" {
		return false, errors.New("Tailscale Serve port 443 does not proxy this origin to Beacon; existing configuration was not changed")
	}
	if len(web.Handlers) != 1 {
		return false, errors.New("the Beacon origin must route exclusively to Beacon; remove the other Tailscale Serve paths on this origin")
	}
	return true, nil
}

// EnsureServe configures only an unused endpoint and confirms what Tailscale actually installed.
func EnsureServe(ctx context.Context, o revieworigin.Origin, run TailCommand, confirm func(string) error) error {
	if run == nil {
		run = Tailscale
	}
	s, err := readServe(ctx, run)
	if err != nil {
		return err
	}
	ready, err := s.ready(o)
	if err != nil || ready {
		return err
	}
	if err := confirm("Run tailscale serve --bg --https=443 " + proxy + "?"); err != nil {
		return err
	}
	if _, err := run(ctx, "serve", "--bg", "--https=443", proxy); err != nil {
		return errors.New("tailscale serve failed; check HTTPS certificates and permission to configure Serve")
	}
	return CheckServe(ctx, o, run)
}

func CheckServe(ctx context.Context, o revieworigin.Origin, run TailCommand) error {
	if !o.Secure() {
		return nil
	}
	if run == nil {
		run = func(ctx context.Context, args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			cmd := tailscaleCommand(ctx, runtime.GOOS, "/"+tailscaleAppCLI, args...)
			cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "LANG=C"}
			return cmd.Output()
		}
	}
	s, err := readServe(ctx, run)
	if err != nil {
		return err
	}
	ready, err := s.ready(o)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("the Tailscale Serve proxy for Beacon is not running")
	}
	return nil
}
