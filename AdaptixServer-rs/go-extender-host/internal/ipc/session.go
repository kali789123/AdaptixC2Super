package ipc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Handler interface {
	HandleRPC(method string, params json.RawMessage) (any, int, error)
	HandleHttpProxy(req *HttpProxyRequest) (*HttpProxyResponse, error)
	HandleTunnelFrame(channelID uint32, op uint32, payload []byte)
	HandleTerminalFrame(terminalID string, op uint32, data []byte)
}

type Session struct {
	conn    net.Conn
	handler Handler
	sendCh  chan Frame
	pending sync.Map // uint32 -> chan Frame
	nextID  atomic.Uint32
	closed  atomic.Bool
	done    chan struct{}
}

func Dial(uri string, handler Handler) (*Session, error) {
	var network, addr string
	if strings.HasPrefix(uri, "unix://") {
		network = "unix"
		addr = strings.TrimPrefix(uri, "unix://")
	} else if strings.HasPrefix(uri, "tcp://") {
		network = "tcp"
		addr = strings.TrimPrefix(uri, "tcp://")
	} else {
		network = "unix"
		addr = uri
	}

	conn, err := net.DialTimeout(network, addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return NewSession(conn, handler), nil
}

func NewSession(conn net.Conn, handler Handler) *Session {
	s := &Session{
		conn:    conn,
		handler: handler,
		sendCh:  make(chan Frame, 4096),
		done:    make(chan struct{}),
	}
	s.nextID.Store(1)
	go s.writeLoop()
	go s.readLoop()
	return s
}

func (s *Session) Done() <-chan struct{} {
	return s.done
}

func (s *Session) Close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.conn.Close()
		close(s.done)
		s.pending.Range(func(key, val any) bool {
			if ch, ok := val.(chan Frame); ok {
				close(ch)
			}
			s.pending.Delete(key)
			return true
		})
	}
}

func (s *Session) sendFrame(f Frame) error {
	if s.closed.Load() {
		return errors.New("ipc session closed")
	}
	select {
	case s.sendCh <- f:
		return nil
	case <-s.done:
		return errors.New("ipc session closed")
	}
}

func (s *Session) writeLoop() {
	defer s.Close()
	for {
		select {
		case <-s.done:
			return
		case f := <-s.sendCh:
			raw, err := f.Encode()
			if err != nil {
				continue
			}
			if _, err := s.conn.Write(raw); err != nil {
				return
			}
		}
	}
}

func (s *Session) readLoop() {
	defer s.Close()
	for {
		f, err := ReadFrame(s.conn)
		if err != nil {
			return
		}
		switch f.Kind {
		case KindRpcResp, KindRpcErr, KindPong:
			if v, ok := s.pending.LoadAndDelete(f.StreamID); ok {
				if ch, ok2 := v.(chan Frame); ok2 {
					ch <- f
				}
			}

		case KindPing:
			_ = s.sendFrame(Frame{
				Kind:     KindPong,
				StreamID: f.StreamID,
				Flags:    0,
			})

		case KindRpcReq:
			reqFrame := f
			go s.dispatchIncomingRPC(reqFrame)

		case KindHttpProxyReq:
			reqFrame := f
			go s.dispatchIncomingHttpProxy(reqFrame)

		case KindDataTunnel:
			if s.handler != nil {
				s.handler.HandleTunnelFrame(f.StreamID, f.Flags, f.Payload)
			}

		case KindDataTerminal:
			if s.handler != nil {
				tid, data, err := DecodeTerminalPayload(f.Payload)
				if err == nil {
					s.handler.HandleTerminalFrame(tid, f.Flags, data)
				}
			}
		}
	}
}

func (s *Session) dispatchIncomingRPC(f Frame) {
	var req RpcRequest
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		s.sendErr(f.StreamID, -32700, "bad rpc json: "+err.Error())
		return
	}
	if s.handler == nil {
		s.sendErr(f.StreamID, -32601, "no handler")
		return
	}
	res, code, err := s.handler.HandleRPC(req.Method, req.Params)
	if err != nil {
		if code == 0 {
			code = -32000
		}
		s.sendErr(f.StreamID, code, err.Error())
		return
	}
	if res == nil {
		res = map[string]bool{"ok": true}
	}
	raw, mErr := json.Marshal(res)
	if mErr != nil {
		s.sendErr(f.StreamID, -32603, mErr.Error())
		return
	}
	_ = s.sendFrame(Frame{
		Kind:     KindRpcResp,
		StreamID: f.StreamID,
		Flags:    0,
		Payload:  raw,
	})
}

func (s *Session) dispatchIncomingHttpProxy(f Frame) {
	req, err := DecodeHttpProxyReq(f.Payload)
	if err != nil {
		s.sendErr(f.StreamID, -32602, err.Error())
		return
	}
	if s.handler == nil {
		s.sendErr(f.StreamID, -32601, "no handler")
		return
	}
	resp, err := s.handler.HandleHttpProxy(req)
	if err != nil {
		s.sendErr(f.StreamID, -32000, err.Error())
		return
	}
	raw, err := EncodeHttpProxyResp(resp)
	if err != nil {
		s.sendErr(f.StreamID, -32603, err.Error())
		return
	}
	_ = s.sendFrame(Frame{
		Kind:     KindHttpProxyResp,
		StreamID: f.StreamID,
		Flags:    0,
		Payload:  raw,
	})
}

func (s *Session) sendErr(streamID uint32, code int, msg string) {
	raw, _ := json.Marshal(RpcErrorPayload{Code: code, Message: msg})
	_ = s.sendFrame(Frame{
		Kind:     KindRpcErr,
		StreamID: streamID,
		Flags:    0,
		Payload:  raw,
	})
}

func (s *Session) Call(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	pBytes, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	reqBytes, err := json.Marshal(RpcRequest{
		Method: method,
		Params: pBytes,
	})
	if err != nil {
		return nil, err
	}

	id := s.nextID.Add(1)
	ch := make(chan Frame, 1)
	s.pending.Store(id, ch)

	if err := s.sendFrame(Frame{
		Kind:     KindRpcReq,
		StreamID: id,
		Flags:    0,
		Payload:  reqBytes,
	}); err != nil {
		s.pending.Delete(id)
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("ipc connection closed")
		}
		if resp.Kind == KindRpcErr {
			var re RpcErrorPayload
			_ = json.Unmarshal(resp.Payload, &re)
			return nil, fmt.Errorf("rpc error (%d): %s", re.Code, re.Message)
		}
		return json.RawMessage(resp.Payload), nil
	case <-timer.C:
		s.pending.Delete(id)
		return nil, errors.New("rpc timeout")
	}
}

func (s *Session) SendTunnelFrame(channelID uint32, op uint32, payload []byte) error {
	return s.sendFrame(Frame{
		Kind:     KindDataTunnel,
		StreamID: channelID,
		Flags:    op,
		Payload:  payload,
	})
}

func (s *Session) SendTerminalFrame(terminalID string, op uint32, data []byte) error {
	payload, err := EncodeTerminalPayload(terminalID, data)
	if err != nil {
		return err
	}
	return s.sendFrame(Frame{
		Kind:     KindDataTerminal,
		StreamID: 0,
		Flags:    op,
		Payload:  payload,
	})
}
