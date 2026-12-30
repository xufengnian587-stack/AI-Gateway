package gateway

import (
	"context"
	"io"
	"time"
)

type idleResetReader struct {
	io.ReadCloser
	timer    *time.Timer
	duration time.Duration
	cancel   context.CancelFunc
}

func (reader *idleResetReader) Read(buffer []byte) (int, error) {
	count, err := reader.ReadCloser.Read(buffer)
	if count > 0 {
		reader.timer.Reset(reader.duration)
	}
	return count, err
}

func (reader *idleResetReader) Close() error {
	reader.timer.Stop()
	reader.cancel()
	return reader.ReadCloser.Close()
}
