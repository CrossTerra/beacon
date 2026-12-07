package notice

import (
	"context"
	"testing"
	"time"
)

func TestAppleScriptNoticeMessageIsOneArgument(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// Exercise the notice command's argument handling without posting a notification.
	const script = `on run argv
return ((count of argv) as text) & linefeed & (item 1 of argv)
end run`
	const message = `-- " & "not AppleScript" & "`
	got, err := osascriptCommand(ctx, script, message).Output()
	if err != nil || string(got) != "1\n"+message+"\n" {
		t.Fatalf("osascript returned %q, %v; want one unchanged argument", got, err)
	}
}
