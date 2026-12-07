package notice

import (
	"context"
	"os/exec"
	"time"
)

const notificationScript = `on run argv
display notification (item 1 of argv) with title "Beacon"
end run`

func Send(ctx context.Context, message string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", notificationScript, "--", message)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	_ = cmd.Run()
}

// AppleScript notifications cannot attach a custom click URL.
func ForApprovals(_ string) func(context.Context, string) { return Send }
