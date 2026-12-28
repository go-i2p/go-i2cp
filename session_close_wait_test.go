package go_i2cp

import (
	"io"
	"net"
	"testing"
	"time"
)

// closeTestSession returns a session of a client connected to a router that
// calls answer when it gets a message from the client.
func closeTestSession(t *testing.T, answer func(*Client, *Session)) *Session {
	c := NewClient(nil)
	router, conn := net.Pipe()
	t.Cleanup(func() { router.Close() })
	c.tcp.conn = conn
	c.connected = true
	sess := NewSession(c, SessionCallbacks{})
	sess.SetID(7)
	c.sessions[7] = sess

	go func() {
		if _, err := router.Read(make([]byte, 1)); err != nil {
			return
		}
		go io.Copy(io.Discard, router)
		answer(c, sess)
	}()
	return sess
}

// TestSessionCloseEndsWithAnswer verifies that Close returns once the router
// has answered instead of after the timeout.
func TestSessionCloseEndsWithAnswer(t *testing.T) {
	disconnect := func(c *Client, _ *Session) { c.onMsgDisconnect(NewStream([]byte("session destroyed"))) }
	tests := map[string]func(*Client, *Session){
		"Disconnect": disconnect,
		"Disconnect after a message": func(c *Client, sess *Session) {
			sess.dispatchMessage(nil, 6, 0, 0, NewStream([]byte("data")))
			disconnect(c, sess)
		},
		"SessionStatus": func(c *Client, _ *Session) {
			c.onMsgSessionStatus(NewStream([]byte{0, 7, byte(I2CP_SESSION_STATUS_DESTROYED)}))
		},
		"SessionStatus and Disconnect": func(c *Client, sess *Session) {
			disconnect(c, sess)
			c.onMsgSessionStatus(NewStream([]byte{0, 7, byte(I2CP_SESSION_STATUS_DESTROYED)}))
		},
	}
	for name, answer := range tests {
		t.Run(name, func(t *testing.T) {
			sess := closeTestSession(t, answer)
			start := time.Now()
			if err := sess.Close(); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(start); waited > 2*time.Second {
				t.Errorf("Close took %v", waited)
			}
			if !sess.IsClosed() {
				t.Error("session is not closed")
			}
		})
	}
}
