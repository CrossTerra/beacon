package notice

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestApprovalNotificationPlatformAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, bus, runtimeDir, help, choice string
		notify, opener, busError            bool
		want                                []string
	}{
		{name: "no binary", bus: "unix:path=/fixture/bus"},
		{name: "no desktop bus", notify: true},
		{name: "no remote bus", notify: true, bus: "tcp:host=example.test,port=1"},
		{name: "no fallback address", notify: true, bus: "unix:path=/fixture/bus;tcp:host=example.test,port=1"},
		{name: "no opener", notify: true, runtimeDir: "/fixture", want: []string{"post"}},
		{name: "old notify-send", notify: true, opener: true, bus: "unix:abstract=fixture", want: []string{"help", "post"}},
		{name: "supported click", notify: true, opener: true, bus: "unix:path=/fixture/bus", help: "--action=[NAME=]Text", choice: "default\n", want: []string{"help", "action", "open"}},
		{name: "desktop unavailable", notify: true, opener: true, bus: "unix:path=/fixture/bus", help: "--action=", busError: true, want: []string{"help", "action"}},
		{name: "unknown response", notify: true, opener: true, bus: "unix:path=/fixture/bus", help: "--action=", choice: "http://example.test", want: []string{"help", "action"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const body = "1 proposal waiting on your passkey (1 agent.run). Open Beacon's Needs you list (beacon status --review)."
			var calls []string
			env := map[string]string{"DBUS_SESSION_BUS_ADDRESS": tc.bus, "XDG_RUNTIME_DIR": tc.runtimeDir, "FIXTURE_SECRET": "not for children"}
			send := linuxApprovalSender(approval.LocalOrigin, func(key string) string { return env[key] }, func(tool string) string {
				if tool == "notify-send" && tc.notify || tool == "xdg-open" && tc.opener {
					return "/usr/bin/" + tool
				}
				return ""
			}, func(_ context.Context, env []string, path string, args ...string) (string, error) {
				if strings.Contains(strings.Join(env, " "), "FIXTURE_SECRET") {
					t.Fatal("child inherited an unrelated environment value")
				}
				if path == "/usr/bin/xdg-open" {
					calls = append(calls, "open")
					if !reflect.DeepEqual(args, []string{approval.LocalOrigin + "/"}) {
						t.Fatalf("unexpected opener arguments: %v", args)
					}
					return "", nil
				}
				if reflect.DeepEqual(args, []string{"--help"}) {
					calls = append(calls, "help")
					return tc.help, nil
				}
				if !reflect.DeepEqual(args[len(args)-3:], []string{"--", "Beacon", body}) {
					t.Fatalf("wrong notification: %v", args)
				}
				if args[0] == "--action=default=Open Beacon" {
					calls = append(calls, "action")
				} else {
					calls = append(calls, "post")
				}
				if tc.busError {
					return "", errors.New("fixture: no notification server")
				}
				return tc.choice, nil
			})
			send(t.Context(), body)
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("calls = %v, want %v", calls, tc.want)
			}
		})
	}
}
