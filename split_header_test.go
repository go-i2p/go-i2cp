package go_i2cp

import (
	"bufio"
	"encoding/binary"
	"net"
	"testing"
)

// TestReceiveSplitHeader verifies that messages are read correctly when their
// header is not in the buffer of the reader as a whole.
func TestReceiveSplitHeader(t *testing.T) {
	const bufferSize = 4096
	for inBuffer := 1; inBuffer < 5; inBuffer++ {
		c := NewClient(nil)
		router, conn := net.Pipe()
		defer router.Close()
		c.tcp.conn = conn
		c.tcp.reader = bufio.NewReaderSize(conn, bufferSize)

		// The first message ends inBuffer bytes before the end of the buffer.
		lengths := []int{bufferSize - inBuffer - 5, 300}
		var data []byte
		for _, length := range lengths {
			data = binary.BigEndian.AppendUint32(data, uint32(length))
			data = append(data, I2CP_MSG_PAYLOAD_MESSAGE)
			data = append(data, make([]byte, length)...)
		}
		go router.Write(data)

		for i, want := range lengths {
			length, msgType, err := c.readMessageHeader()
			if err != nil || int(length) != want || msgType != I2CP_MSG_PAYLOAD_MESSAGE {
				t.Fatalf("%d header bytes in the buffer: message %d has length %d, type %d, error %v, want length %d, type %d",
					inBuffer, i, length, msgType, err, want, I2CP_MSG_PAYLOAD_MESSAGE)
			}
			if err := c.receiveMessageBody(length, NewStream(nil)); err != nil {
				t.Fatal(err)
			}
		}
	}
}
