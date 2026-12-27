package server

import (
	"sync"
	"time"
)

// totpReplayWindow bounds how long an accepted TOTP code is remembered. The
// validator runs with skew 1, so a single code value is accepted across three
// 30s steps (previous/current/next) — up to ~90s of real validity. The window
// must cover that whole span so a code can't be replayed before it is remembered;
// keep it >= period*(2*skew+1) = 90s.
const totpReplayWindow = 90 * time.Second

// totpReplay records recently-accepted (admin, code) pairs so a single TOTP code
// cannot be replayed within its short validity window — e.g. by an attacker who
// phished or sniffed one code and races the legitimate admin. State is in-memory
// and self-pruning. After a restart, the step kept in the database
// (UseTOTPStep) still refuses a code that was accepted before it.
type totpReplay struct {
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

func newTOTPReplay(now func() time.Time) *totpReplay {
	return &totpReplay{seen: make(map[string]time.Time), now: now}
}

// used reports whether (email, code) was recorded within totpReplayWindow,
// without recording it. checkTOTPCode asks it before the stored step is
// written and records the code (remember) only once that write has
// succeeded, so a code refused for a database error can be entered again.
func (g *totpReplay) used(email, code string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seenLocked(email+"\x00"+code, g.now())
}

// remember records (email, code) as used now.
func (g *totpReplay) remember(email, code string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen[email+"\x00"+code] = g.now()
}

// seenLocked prunes the entries past the window and reports whether key is
// among the rest. Its caller holds g.mu.
func (g *totpReplay) seenLocked(key string, now time.Time) bool {
	for k, t := range g.seen {
		if now.Sub(t) > totpReplayWindow {
			delete(g.seen, k)
		}
	}
	if t, ok := g.seen[key]; ok && now.Sub(t) <= totpReplayWindow {
		return true
	}
	return false
}
