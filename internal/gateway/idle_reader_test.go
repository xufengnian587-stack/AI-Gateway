package gateway

import (
	"context"
	"io"
	"testing"
	"time"
)

func TestIdleResetReaderKeepsActiveStreamAlive(t *testing.T) {
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	idle := 100 * time.Millisecond
	timer := time.AfterFunc(idle, cancel)
	wrapped := &idleResetReader{ReadCloser: reader, timer: timer, duration: idle, cancel: cancel}
	go func() {
		for index := 0; index < 4; index++ {
			time.Sleep(30 * time.Millisecond)
			_, _ = writer.Write([]byte("x"))
		}
		_ = writer.Close()
	}()
	buffer := make([]byte, 1)
	for {
		_, err := wrapped.Read(buffer)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-ctx.Done():
		t.Fatal("idle reader canceled an active stream")
	default:
	}
	time.Sleep(150 * time.Millisecond)
	select {
	case <-ctx.Done():
	default:
		t.Fatal("idle reader did not cancel a stalled stream")
	}
	_ = wrapped.Close()
}

func TestDropOldestMessagePreservesSystemPrompt(t *testing.T) {
	payload := map[string]any{"messages": []any{
		map[string]any{"role": "system", "content": "system"},
		map[string]any{"role": "user", "content": "old"},
		map[string]any{"role": "assistant", "content": "reply"},
		map[string]any{"role": "user", "content": "new"},
	}}
	if !dropOldestMessage(payload) {
		t.Fatal("oldest message was not dropped")
	}
	messages := payload["messages"].([]any)
	if len(messages) != 3 || messages[0].(map[string]any)["role"] != "system" ||
		messages[1].(map[string]any)["content"] != "reply" {
		t.Fatalf("unexpected messages after truncation: %#v", messages)
	}
}
