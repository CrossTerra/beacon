package review

import (
	"fmt"
	"time"
)

type feedTimeText struct {
	UTC, Local, Relative string
}

func displayFeedTime(instant, now time.Time) feedTimeText {
	if instant.IsZero() {
		return feedTimeText{Local: "time unknown"}
	}
	// Use the service host's zone, not the browser's. The page is useful without JS
	// and readers on Tailscale see the same timeline as the person at the Mac.
	local, today := instant.In(time.Local), now.In(time.Local)
	format := "15:04"
	if local.Year() != today.Year() {
		format = "2 Jan 2006, 15:04"
	} else if local.YearDay() != today.YearDay() {
		format = "2 Jan, 15:04"
	}
	return feedTimeText{exactFeedTime(instant), local.Format(format), relativeFeedTime(instant, now)}
}

func exactFeedTime(instant time.Time) string {
	if instant.IsZero() {
		return ""
	}
	return instant.UTC().Format(time.RFC3339Nano)
}

func relativeFeedTime(instant, now time.Time) string {
	delta := now.Sub(instant)
	future := delta < 0
	delta = delta.Abs()
	if delta < time.Minute {
		if future {
			return "in less than a minute"
		}
		return "just now"
	}
	n, unit := int(delta/time.Minute), "minute"
	if delta >= 24*time.Hour {
		n, unit = int(delta/(24*time.Hour)), "day"
	} else if delta >= time.Hour {
		n, unit = int(delta/time.Hour), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	if future {
		return fmt.Sprintf("in %d %s", n, unit)
	}
	return fmt.Sprintf("%d %s ago", n, unit)
}
