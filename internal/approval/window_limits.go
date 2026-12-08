package approval

import (
	"slices"
	"time"
)

const (
	DefaultWindowStartsPerHour   = 100
	MaxWindowStartsPerHour       = 200
	DefaultWindowStartsPerMinute = 5
	MaxWindowStartsPerMinute     = 5
)

type limitStamp struct {
	boot   string
	uptime time.Duration
}

type windowLimits struct {
	starts    []time.Time  // process steady clock, shared by all windows
	recorded  []limitStamp // latest MaxWindowStartsPerHour dispatch frames, in journal order
	perHour   int
	perMinute int
	boot      string
	uptime    func() (time.Duration, bool)
	loaded    bool
}

// full checks both rolling limits; the hard limit takes precedence over waiting.
func (l *windowLimits) full(now time.Time) (soft, hard bool) {
	l.starts = slices.DeleteFunc(l.starts, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(l.starts) >= l.perHour {
		return false, true
	}
	minute := 0
	for _, t := range l.starts {
		if now.Sub(t) < time.Minute {
			minute++
		}
	}
	return minute >= l.perMinute, false
}

func (j *Journal) SetWindowStartsPerMinute(limit int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if limit < 1 || limit > MaxWindowStartsPerMinute || j.window != nil || j.windowLimits.loaded {
		return ErrTransition
	}
	j.windowLimits.perMinute = limit
	return nil
}

func (l *windowLimits) record(boot string, up time.Duration) {
	// Retain enough history for any startup setting, even if the owner changes the cap.
	if len(l.recorded) == MaxWindowStartsPerHour {
		copy(l.recorded, l.recorded[1:])
		l.recorded = l.recorded[:MaxWindowStartsPerHour-1]
	}
	l.recorded = append(l.recorded, limitStamp{boot, up})
}

// SetWindowStartsPerHour applies the owner setting at startup, before opening a window or restoring its clock.
func (j *Journal) SetWindowStartsPerHour(limit int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if limit < 1 || limit > MaxWindowStartsPerHour || j.window != nil || j.windowLimits.loaded {
		return ErrTransition
	}
	j.windowLimits.perHour = limit
	return nil
}

// SetWindowLimitClock is called once by the socket startup before it accepts requests.
// A boot-relative steady reading survives a service restart, not a machine reboot.
func (j *Journal) SetWindowLimitClock(boot string, uptime func() (time.Duration, bool)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	l := &j.windowLimits
	if l.loaded || !bootSessionID.matches(boot) {
		return
	}
	l.boot, l.uptime, l.loaded = boot, uptime, true
	var up time.Duration
	var ok bool
	if uptime != nil {
		up, ok = uptime()
	}
	now := j.steadyNow()
	for _, stamp := range l.recorded {
		if stamp.boot != "" && stamp.boot != boot {
			continue
		}
		if stamp.boot == "" || !ok || up < stamp.uptime {
			// Wall time cannot safely age an unstamped start. Charge it at restart.
			l.starts = append(l.starts, now)
		} else if age := up - stamp.uptime; age < time.Hour {
			l.starts = append(l.starts, now.Add(-age))
		}
	}
}
