package gateway

import (
	"bufio"
	"bytes"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"
)

type maskingResponseWriter struct {
	gin.ResponseWriter
	replacements map[string]string
	maxToken     int
	pending      []byte
	count        int
}

func newMaskingResponseWriter(writer gin.ResponseWriter, replacements map[string]string) *maskingResponseWriter {
	maxToken := 0
	for token := range replacements {
		if len(token) > maxToken {
			maxToken = len(token)
		}
	}
	return &maskingResponseWriter{ResponseWriter: writer, replacements: replacements, maxToken: maxToken}
}

func (w *maskingResponseWriter) Write(data []byte) (int, error) {
	w.pending = append(w.pending, data...)
	ready := len(w.pending)
	if ready > w.maxToken {
		ready -= w.maxToken
	} else {
		ready = 0
	}
	if ready > 0 {
		w.emit(w.pending[:ready], false)
		w.pending = append([]byte(nil), w.pending[ready:]...)
	}
	return len(data), nil
}

func (w *maskingResponseWriter) emit(data []byte, final bool) {
	output := data
	for token, original := range w.replacements {
		count := bytes.Count(output, []byte(token))
		if count > 0 {
			w.count += count
			output = bytes.ReplaceAll(output, []byte(token), []byte(original))
		}
	}
	if len(output) > 0 {
		_, _ = w.ResponseWriter.Write(output)
	}
	_ = final
}

func (w *maskingResponseWriter) Flush() {
	w.ResponseWriter.Flush()
}

func (w *maskingResponseWriter) Finish() {
	if len(w.pending) > 0 {
		w.emit(w.pending, true)
		w.pending = nil
	}
}

func (w *maskingResponseWriter) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
}

func (w *maskingResponseWriter) Status() int {
	return w.ResponseWriter.Status()
}

func (w *maskingResponseWriter) Size() int {
	return w.ResponseWriter.Size()
}

func (w *maskingResponseWriter) WriteHeaderNow() {
	w.ResponseWriter.WriteHeaderNow()
}

func (w *maskingResponseWriter) Written() bool {
	return w.ResponseWriter.Written()
}

func (w *maskingResponseWriter) WriteString(value string) (int, error) {
	return w.Write([]byte(value))
}

func (w *maskingResponseWriter) Pusher() http.Pusher {
	return w.ResponseWriter.Pusher()
}

func (w *maskingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.ResponseWriter.Hijack()
}

func (w *maskingResponseWriter) CloseNotify() <-chan bool {
	return w.ResponseWriter.CloseNotify()
}
