package approval

import "context"

type waitCustody struct {
	grant  int64
	cancel context.CancelFunc
}

// HoldWaitCustody registers cancel for one approved wait's grant. The journal
// calls it within the same critical section as any committed change that
// ends that wait (decline, expiry, lapse, stop or claim), before the change
// returns. If the wait has already ended, cancel runs now. The returned
// function unregisters it.
func (j *Journal) HoldWaitCustody(id string, grant int64, cancel context.CancelFunc) func() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.custody == nil {
		j.custody = make(map[string]waitCustody)
	}
	j.custody[id] = waitCustody{grant, cancel}
	j.endCustody()
	return func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		if c, ok := j.custody[id]; ok && c.grant == grant {
			delete(j.custody, id)
		}
	}
}

// endCustody runs with j.mu held after every change notification.
func (j *Journal) endCustody() {
	for id, c := range j.custody {
		s := j.states[id]
		if j.lock == nil || !j.healthy() || s == nil || s.Status != "waiting" || s.Frozen == nil || s.Frozen.Version != c.grant {
			c.cancel()
			delete(j.custody, id)
		}
	}
}
