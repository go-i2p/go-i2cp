package go_i2cp

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// TestSendMessageDoesNotWaitForProcessIO verifies that messages are sent while
// ProcessIO is busy with incoming messages. It can be for as long as a download
// takes.
func TestSendMessageDoesNotWaitForProcessIO(t *testing.T) {
	c := NewClient(nil)
	router, conn := net.Pipe()
	defer func() { _ = router.Close() }()
	c.tcp.conn = conn
	c.connected = true
	sess := NewSession(c, SessionCallbacks{})
	dest, err := NewDestination(c.crypto)
	if err != nil {
		t.Fatal(err)
	}

	failed := make(chan error, 1)
	go func() { failed <- sess.SendMessage(dest, 6, 1, 2, NewStream([]byte("data")), 0) }()

	if err := router.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 5)
	if _, err := io.ReadFull(router, header); err != nil {
		t.Fatalf("the message was not sent: %v", err)
	}
	if header[4] != I2CP_MSG_SEND_MESSAGE {
		t.Errorf("message type %d, want %d", header[4], I2CP_MSG_SEND_MESSAGE)
	}
	if _, err := io.CopyN(io.Discard, router, int64(binary.BigEndian.Uint32(header))); err != nil {
		t.Fatal(err)
	}
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
}
