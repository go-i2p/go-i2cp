package go_i2cp

import (
	"errors"
	"testing"
	"time"
)

// TestRefusedSessionIsReported verifies that the session learns at once that the
// router didn't create it. The router has no session ID to send in that case.
func TestRefusedSessionIsReported(t *testing.T) {
	for name, status := range map[string]SessionStatus{
		"destroyed": I2CP_SESSION_STATUS_DESTROYED,
		"invalid":   I2CP_SESSION_STATUS_INVALID,
		"refused":   I2CP_SESSION_STATUS_REFUSED,
	} {
		t.Run(name, func(t *testing.T) {
			statuses := make(chan SessionStatus, 1)
			c := NewClient(nil)
			sess := NewSession(c, SessionCallbacks{
				OnStatus: func(_ *Session, status SessionStatus) { statuses <- status },
			})
			c.sessionMu.Lock()
			c.currentSession = sess
			c.sessionMu.Unlock()

			c.onMsgSessionStatus(NewStream([]byte{0, 0, byte(status)}))

			select {
			case got := <-statuses:
				if got != status {
					t.Errorf("got status %v, want %v", got, status)
				}
			case <-time.After(time.Second):
				t.Error("the session got no status")
			}
		})
	}
}

// TestCreateSessionSyncRefused verifies that CreateSessionSync returns
// ErrSessionRefused instead of waiting until the context ends.
func TestCreateSessionSyncRefused(t *testing.T) {
	sessionCreated := make(chan error, 1)
	sess := NewSession(NewClient(nil), SessionCallbacks{})
	wrapSessionCallbacks(sess, sessionCreated)

	sess.dispatchStatus(I2CP_SESSION_STATUS_REFUSED)

	select {
	case err := <-sessionCreated:
		if !errors.Is(err, ErrSessionRefused) {
			t.Errorf("got error %v, want %v", err, ErrSessionRefused)
		}
	case <-time.After(time.Second):
		t.Error("CreateSessionSync would still wait")
	}
}
