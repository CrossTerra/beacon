package notice

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/godbus/dbus/v5"
)

// Use only a single local bus, with no implicit autolaunch, fallback list or TCP transport.
var localBus = regexp.MustCompile(`^unix:(path=/|abstract=)[A-Za-z0-9_/%.-]+(,guid=[a-fA-F0-9]{32})?$`)

const desktopPath = "/usr/bin:/bin"

// The command protocol is tested without a desktop session, on both build hosts.
func linuxApprovalSender(origin string, getenv, lookup func(string) string,
	run func(context.Context, []string, string, ...string) (string, error)) func(context.Context, string) {
	return func(ctx context.Context, message string) {
		if ctx.Err() != nil {
			return
		}
		notify := lookup("notify-send")
		if notify == "" {
			return
		}
		addr := getenv("DBUS_SESSION_BUS_ADDRESS")
		if addr == "" {
			dir := getenv("XDG_RUNTIME_DIR")
			if !filepath.IsAbs(dir) {
				return
			}
			addr = "unix:path=" + dbus.EscapeBusAddressValue(filepath.Join(dir, "bus"))
		}
		if !localBus.MatchString(addr) {
			return
		}
		env := []string{"PATH=" + desktopPath, "LANG=C", "DBUS_SESSION_BUS_ADDRESS=" + addr}
		args := []string{"--app-name=Beacon", "--", "Beacon", message}
		open := lookup("xdg-open")
		if open != "" && approval.ValidOriginURL(origin) {
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			help, err := run(probe, env, notify, "--help")
			cancel()
			if err == nil && strings.Contains(help, "--action=") {
				click, cancel := context.WithTimeout(ctx, 50*time.Second)
				choice, err := run(click, env, notify, append([]string{"--action=default=Open Beacon", "--expire-time=45000"}, args...)...)
				cancel()
				if err == nil && strings.TrimSpace(choice) == "default" {
					for _, key := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
						if value := getenv(key); value != "" {
							env = append(env, key+"="+value)
						}
					}
					launch, cancel := context.WithTimeout(ctx, 2*time.Second)
					defer cancel()
					_, _ = run(launch, env, open, origin+"/")
				}
				return // an error or timeout can still have posted a notice; do not send it again
			}
		}
		post, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, _ = run(post, env, notify, args...)
	}
}
