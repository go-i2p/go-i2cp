package go_i2cp

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestReadErrorClosesConnection verifies that the connection is closed after a
// message that can't be read, and that Close doesn't wait for answers then.
func TestReadErrorClosesConnection(t *testing.T) {
	conn, router := net.Pipe()
	defer func() { _ = router.Close() }()
	c := NewClient(nil)
	c.tcp.conn, c.tcp.reader = conn, bufio.NewReader(conn)
	c.connected = true
	sess := NewSession(c, SessionCallbacks{})
	sess.id = 7
	c.sessions[7] = sess

	go func() { _, _ = router.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff}) }()
	if err := c.ProcessIO(context.Background()); err == nil {
		t.Fatal("ProcessIO returned no error")
	}

	_ = router.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := router.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read on the router side: %v, want EOF", err)
	}
	go func() {
		_ = router.SetReadDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, router)
	}()
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Errorf("Close took %v", waited)
	}
}
