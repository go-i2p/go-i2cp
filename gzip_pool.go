package go_i2cp

import (
	"bytes"
	"compress/gzip"
	"io"
	"sync"
)

// A gzip writer takes about 800 KB and a reader 40 KB, too much to build for
// every message. Neither holds on to a message while it waits in its pool.
type pooledGzipWriter struct {
	out struct{ io.Writer }
	*gzip.Writer
}

type pooledGzipReader struct {
	in bytes.Reader
	gzip.Reader
}

var (
	gzipWriters = sync.Pool{New: func() any {
		w := &pooledGzipWriter{}
		w.Writer = gzip.NewWriter(&w.out)
		return w
	}}
	gzipReaders = sync.Pool{New: func() any { return new(pooledGzipReader) }}
)

func getGzipWriter(out io.Writer) *pooledGzipWriter {
	w := gzipWriters.Get().(*pooledGzipWriter)
	w.out.Writer = out
	w.Reset(&w.out)
	return w
}

func (w *pooledGzipWriter) release() {
	w.out.Writer = nil
	gzipWriters.Put(w)
}

func getGzipReader(data []byte) (*pooledGzipReader, error) {
	r := gzipReaders.Get().(*pooledGzipReader)
	r.in.Reset(data)
	if err := r.Reset(&r.in); err != nil {
		r.release()
		return nil, err
	}
	return r, nil
}

func (r *pooledGzipReader) release() {
	r.in.Reset(nil)
	gzipReaders.Put(r)
}
