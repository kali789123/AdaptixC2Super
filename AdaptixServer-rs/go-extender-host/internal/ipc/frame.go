package ipc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	FrameMagic0    = 'A'
	FrameMagic1    = 'X'
	FrameVersion   = 1
	FrameHeaderLen = 16
	MaxFramePayload = 64 * 1024 * 1024

	KindRpcReq        uint8 = 0x01
	KindRpcResp       uint8 = 0x02
	KindRpcErr        uint8 = 0x03
	KindDataTunnel    uint8 = 0x10
	KindDataTerminal  uint8 = 0x11
	KindHttpProxyReq  uint8 = 0x12
	KindHttpProxyResp uint8 = 0x13
	KindPing          uint8 = 0x20
	KindPong          uint8 = 0x21

	StreamOpData   uint32 = 1
	StreamOpPause  uint32 = 2
	StreamOpResume uint32 = 3
	StreamOpClose  uint32 = 4
	StreamOpHalt   uint32 = 5
)

var (
	ErrInvalidMagic   = errors.New("invalid frame magic")
	ErrUnsupportedVer = errors.New("unsupported frame version")
	ErrPayloadTooBig  = errors.New("frame payload too large")
)

type Frame struct {
	Kind     uint8
	StreamID uint32
	Flags    uint32
	Payload  []byte
}

type RpcRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type RpcErrorPayload struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type HttpProxyRequestMeta struct {
	Method   string              `json:"method"`
	Path     string              `json:"path"`
	Query    string              `json:"query"`
	Headers  map[string][]string `json:"headers"`
	Username string              `json:"username"`
	Public   bool                `json:"public"`
}

type HttpProxyResponseMeta struct {
	Status  uint16              `json:"status"`
	Headers map[string][]string `json:"headers"`
}

type HttpProxyRequest struct {
	Meta HttpProxyRequestMeta
	Body []byte
}

type HttpProxyResponse struct {
	Meta HttpProxyResponseMeta
	Body []byte
}

func (f Frame) Encode() ([]byte, error) {
	if len(f.Payload) > MaxFramePayload {
		return nil, ErrPayloadTooBig
	}
	out := make([]byte, FrameHeaderLen+len(f.Payload))
	out[0] = FrameMagic0
	out[1] = FrameMagic1
	out[2] = FrameVersion
	out[3] = f.Kind
	binary.BigEndian.PutUint32(out[4:8], f.StreamID)
	binary.BigEndian.PutUint32(out[8:12], f.Flags)
	binary.BigEndian.PutUint32(out[12:16], uint32(len(f.Payload)))
	copy(out[FrameHeaderLen:], f.Payload)
	return out, nil
}

func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [FrameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != FrameMagic0 || hdr[1] != FrameMagic1 {
		return Frame{}, ErrInvalidMagic
	}
	if hdr[2] != FrameVersion {
		return Frame{}, fmt.Errorf("%w: %d", ErrUnsupportedVer, hdr[2])
	}
	kind := hdr[3]
	streamID := binary.BigEndian.Uint32(hdr[4:8])
	flags := binary.BigEndian.Uint32(hdr[8:12])
	length := binary.BigEndian.Uint32(hdr[12:16])
	if int(length) > MaxFramePayload {
		return Frame{}, ErrPayloadTooBig
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Kind:     kind,
		StreamID: streamID,
		Flags:    flags,
		Payload:  payload,
	}, nil
}

func EncodeTerminalPayload(terminalID string, data []byte) ([]byte, error) {
	idBytes := []byte(terminalID)
	if len(idBytes) > 0xffff {
		return nil, errors.New("terminal_id too long")
	}
	buf := make([]byte, 2+len(idBytes)+len(data))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(idBytes)))
	copy(buf[2:2+len(idBytes)], idBytes)
	copy(buf[2+len(idBytes):], data)
	return buf, nil
}

func DecodeTerminalPayload(payload []byte) (string, []byte, error) {
	if len(payload) < 2 {
		return "", nil, errors.New("truncated terminal frame")
	}
	idLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+idLen {
		return "", nil, errors.New("truncated terminal id")
	}
	return string(payload[2 : 2+idLen]), payload[2+idLen:], nil
}

func DecodeHttpProxyReq(payload []byte) (*HttpProxyRequest, error) {
	if len(payload) < 4 {
		return nil, errors.New("truncated http proxy req")
	}
	metaLen := int(binary.BigEndian.Uint32(payload[0:4]))
	if len(payload) < 4+metaLen {
		return nil, errors.New("truncated http proxy meta")
	}
	var meta HttpProxyRequestMeta
	if err := json.Unmarshal(payload[4:4+metaLen], &meta); err != nil {
		return nil, err
	}
	return &HttpProxyRequest{
		Meta: meta,
		Body: payload[4+metaLen:],
	}, nil
}

func EncodeHttpProxyResp(resp *HttpProxyResponse) ([]byte, error) {
	metaBytes, err := json.Marshal(resp.Meta)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(metaBytes)+len(resp.Body))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(metaBytes)))
	copy(out[4:4+len(metaBytes)], metaBytes)
	copy(out[4+len(metaBytes):], resp.Body)
	return out, nil
}
