package notice

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/godbus/dbus/v5"
)

func Send(ctx context.Context, message string) {
	addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if addr == "" {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if !filepath.IsAbs(dir) {
			return
		}
		addr = "unix:path=" + dbus.EscapeBusAddressValue(filepath.Join(dir, "bus"))
	}
	c, err := dbus.Connect(addr)
	if err != nil {
		return
	}
	defer c.Close()
	const api = "org.freedesktop.Notifications"
	_ = c.Object(api, "/org/freedesktop/Notifications").CallWithContext(ctx, api+".Notify", 0,
		"Beacon", uint32(0), "", "Beacon", message, []string{}, map[string]dbus.Variant{}, int32(-1)).Err
}

// ForApprovals never starts a process when notify-send or a local desktop bus is unavailable.
func ForApprovals(origin string) func(context.Context, string) {
	return linuxApprovalSender(origin, os.Getenv, systemTool, runDesktop)
}

func systemTool(name string) string {
	for _, dir := range filepath.SplitList(desktopPath) {
		if path, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return path
		}
	}
	return ""
}

func runDesktop(ctx context.Context, env []string, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	if filepath.Base(path) == "xdg-open" {
		return "", cmd.Run() // the browser need not close stdout for the notice worker to advance
	}
	b, err := cmd.Output()
	return string(b), err
}
