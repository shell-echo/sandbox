package docker

import (
	"context"
	"io"
	"sync"
	"testing"
)

func TestCDPLiveClientEnqueueConcurrentWithDoneDoesNotPanic(t *testing.T) {
	c := &cdpLiveClient{
		frames:  make(chan []byte, 2),
		done:    make(chan struct{}),
		pending: make(map[int64]chan cdpCallResult),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() { _, _ = io.Copy(io.Discard, pr) }()

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		pumpCDPFramesToEncoder(ctx, c.done, c.frames, pw, 10)
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		jpg := []byte{0xff, 0xd8, 0xff, 0xd9}
		for range 500 {
			c.enqueueLatestFrame(jpg)
		}
	}()

	close(c.done)
	wg.Wait()
	<-pumpDone
}
