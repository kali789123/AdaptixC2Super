package ipc

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"
)

type echoHandler struct{}

func (e *echoHandler) HandleRPC(method string, params json.RawMessage) (any, int, error) {
	return map[string]any{"echo": method, "params": json.RawMessage(params)}, 0, nil
}

func (e *echoHandler) HandleHttpProxy(req *HttpProxyRequest) (*HttpProxyResponse, error) {
	return &HttpProxyResponse{
		Meta: HttpProxyResponseMeta{
			Status:  200,
			Headers: map[string][]string{"X-Test": {"ok"}},
		},
		Body: append([]byte("hello:"), req.Body...),
	}, nil
}

func (e *echoHandler) HandleTunnelFrame(channelID uint32, op uint32, payload []byte) {}
func (e *echoHandler) HandleTerminalFrame(terminalID string, op uint32, data []byte) {}

func TestFrameAndSessionRoundtrip(t *testing.T) {
	c1, c2 := net.Pipe()
	s1 := NewSession(c1, &echoHandler{})
	s2 := NewSession(c2, &echoHandler{})
	defer s1.Close()
	defer s2.Close()

	res, err := s1.Call("PingTest", map[string]string{"a": "b"}, 5*time.Second)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !bytes.Contains(res, []byte("PingTest")) {
		t.Fatalf("unexpected response: %s", string(res))
	}

	tp, err := EncodeTerminalPayload("term01", []byte("ls\n"))
	if err != nil {
		t.Fatal(err)
	}
	tid, body, err := DecodeTerminalPayload(tp)
	if err != nil || tid != "term01" || string(body) != "ls\n" {
		t.Fatalf("terminal payload mismatch: %v %q %q", err, tid, string(body))
	}
}
