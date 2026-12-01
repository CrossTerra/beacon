package approval

import "time"

type limitStamp struct {
	boot   string
	uptime time.Duration
}

type windowLimits struct {
	starts   []time.Time  // process steady clock, shared by all windows
	recorded []limitStamp // latest ten physical dispatch frames, in journal order
	boot     string
	uptime   func() (time.Duration, bool)
	loaded   bool
}

func (l *windowLimits) record(boot string, up time.Duration) {
	if len(l.recorded) == 10 {
		copy(l.recorded, l.recorded[1:])
		l.recorded = l.recorded[:9]
	}
	l.recorded = append(l.recorded, limitStamp{boot, up})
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
