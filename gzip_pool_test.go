package go_i2cp

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func randomPayload(r *rand.Rand, size int) []byte {
	data := make([]byte, size)
	if r.IntN(2) == 0 {
		copy(data, strings.Repeat("<p>text that compresses</p>\n", size/28+1))
		return data
	}
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	return data
}

// TestGzipSameBytes sends from many goroutines at once and compares each
// message with one from a new gzip writer.
func TestGzipSameBytes(t *testing.T) {
	c := &Client{}
	var wg sync.WaitGroup
	for seed := range uint64(8) {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed, 1))
			for range 40 {
				data := randomPayload(r, r.IntN(1<<r.IntN(17)))
				protocol, src, dst := uint8(r.Uint32()), uint16(r.Uint32()), uint16(r.Uint32())
				var want bytes.Buffer
				w := gzip.NewWriter(&want)
				w.Write(data)
				w.Close()
				binary.BigEndian.PutUint16(want.Bytes()[4:6], src)
				binary.BigEndian.PutUint16(want.Bytes()[6:8], dst)
				want.Bytes()[9] = protocol

				sent, err := c.compressPayload(NewStream(bytes.Clone(data)), protocol, src, dst)
				if err != nil {
					t.Error(err)
					return
				}
				runtime.Gosched()
				if !bytes.Equal(sent.Bytes(), want.Bytes()) {
					t.Errorf("%d bytes: not the same as from a new writer", len(data))
				}

				// A damaged message must not harm the one after it.
				damaged := bytes.Clone(sent.Bytes())
				damaged[r.IntN(len(damaged))] ^= 0xff
				c.decompressGzipPayload(damaged)
				if _, err := c.decompressGzipPayload(damaged[:len(damaged)/2]); err == nil {
					t.Error("half a message was accepted")
				}
				got, err := c.decompressGzipPayload(sent.Bytes())
				if err != nil {
					t.Error(err)
					return
				}
				runtime.Gosched()
				if !bytes.Equal(got.Bytes(), data) {
					t.Errorf("%d bytes: not the same after decompressing", len(data))
				}
			}
		})
	}
	wg.Wait()
}

// TestGzipWrongSize covers messages that claim another size than they have.
func TestGzipWrongSize(t *testing.T) {
	c := &Client{}
	sent, err := c.compressPayload(NewStream(make([]byte, 5000)), 6, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []uint32{0, 4999, 5001, 1<<32 - 1} {
		binary.LittleEndian.PutUint32(sent.Bytes()[sent.Len()-4:], size)
		if _, err := c.decompressGzipPayload(sent.Bytes()); err == nil {
			t.Errorf("size %d instead of 5000 was accepted", size)
		}
	}
}

func TestGzipAllocations(t *testing.T) {
	c := &Client{}
	data := randomPayload(rand.New(rand.NewPCG(1, 1)), 1730)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	const messages = 200
	for range messages {
		sent, err := c.compressPayload(NewStream(data), 6, 1, 2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.decompressGzipPayload(sent.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	// About 5 KB, or 220 KB with -race, which empties pools at random.
	// New state for each message takes 900 KB.
	if per := (after.TotalAlloc - before.TotalAlloc) / messages; per > 450_000 {
		t.Errorf("%d bytes allocated for each message", per)
	}
}
