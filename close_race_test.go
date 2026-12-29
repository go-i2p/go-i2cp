package go_i2cp

import (
	"sync"
	"testing"
)

// TestCloseDuringDisconnect verifies that a client can be closed while a
// Disconnect message of the router is handled. Run with -race.
func TestCloseDuringDisconnect(t *testing.T) {
	c := NewClient(nil)
	c.connected = true

	message := NewStream(nil)
	if err := message.WriteLenPrefixedString("bye"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.onMsgDisconnect(message)
	}()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	wg.Wait()

	if c.IsConnected() {
		t.Error("the client should not be connected")
	}
}
