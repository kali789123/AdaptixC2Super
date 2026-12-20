package extender

import (
	"adaptix-extender-host/internal/ipc"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Adaptix-Framework/axc2"
	"github.com/goccy/go-yaml"
)

type ExConfigListener struct {
	ExtenderType string `yaml:"extender_type"`
	ExtenderFile string `yaml:"extender_file"`
	AxFile       string `yaml:"ax_file"`
	ListenerName string `yaml:"listener_name"`
	ListenerType string `yaml:"listener_type"`
	Protocol     string `yaml:"protocol"`
}

type ExConfigAgent struct {
	ExtenderType   string   `yaml:"extender_type"`
	ExtenderFile   string   `yaml:"extender_file"`
	AxFile         string   `yaml:"ax_file"`
	AgentName      string   `yaml:"agent_name"`
	AgentWatermark string   `yaml:"agent_watermark"`
	Listeners      []string `yaml:"listeners"`
	MultiListeners bool     `yaml:"multi_listeners"`
}

type ExConfigService struct {
	ExtenderType  string `yaml:"extender_type"`
	ExtenderFile  string `yaml:"extender_file"`
	AxFile        string `yaml:"ax_file"`
	ServiceName   string `yaml:"service_name"`
	ServiceConfig string `yaml:"service_config"`
}

type pipePair struct {
	prSrv *io.PipeReader
	pwSrv *io.PipeWriter
	prTun *io.PipeReader
	pwTun *io.PipeWriter
	once  sync.Once
}

func newPipePair() *pipePair {
	prSrv, pwSrv := io.Pipe()
	prTun, pwTun := io.Pipe()
	return &pipePair{
		prSrv: prSrv,
		pwSrv: pwSrv,
		prTun: prTun,
		pwTun: pwTun,
	}
}

func (p *pipePair) closeAll() {
	p.once.Do(func() {
		_ = p.pwSrv.Close()
		_ = p.prSrv.Close()
		_ = p.pwTun.Close()
		_ = p.prTun.Close()
	})
}

type routeHandler struct {
	authedRaw    func(w http.ResponseWriter, r *http.Request, username string)
	authedSimple func(username string, body []byte) (int, []byte)
	publicRaw    func(w http.ResponseWriter, r *http.Request)
	publicSimple func(body []byte) (int, []byte)
}

type Host struct {
	session     *ipc.Session
	ts          *SidecarTeamserver
	listenerDir string

	mu              sync.RWMutex
	listenerModules map[string]adaptix.PluginListener
	activeListeners map[string]adaptix.ExtenderListener
	agentModules    map[string]adaptix.PluginAgent
	activeAgents    map[string]adaptix.ExtenderAgent
	serviceModules  map[string]adaptix.PluginService

	routesMu     sync.RWMutex
	authRoutes   map[string]routeHandler
	publicRoutes map[string]routeHandler

	hooksMu sync.RWMutex
	hooks   map[string]func(event any) error

	pipesMu       sync.RWMutex
	tunnelPipes   map[uint32]*pipePair
	terminalPipes map[string]*pipePair

	buildsMu   sync.Mutex
	buildProcs map[string][]*exec.Cmd
}

func NewHost(listenerDir string) *Host {
	h := &Host{
		listenerDir:     listenerDir,
		listenerModules: make(map[string]adaptix.PluginListener),
		activeListeners: make(map[string]adaptix.ExtenderListener),
		agentModules:    make(map[string]adaptix.PluginAgent),
		activeAgents:    make(map[string]adaptix.ExtenderAgent),
		serviceModules:  make(map[string]adaptix.PluginService),
		authRoutes:      make(map[string]routeHandler),
		publicRoutes:    make(map[string]routeHandler),
		hooks:           make(map[string]func(event any) error),
		tunnelPipes:     make(map[uint32]*pipePair),
		terminalPipes:   make(map[string]*pipePair),
		buildProcs:      make(map[string][]*exec.Cmd),
	}
	h.ts = &SidecarTeamserver{host: h}
	return h
}

func (h *Host) AttachSession(s *ipc.Session) {
	h.session = s
}

func (h *Host) Teamserver() *SidecarTeamserver {
	return h.ts
}

func (h *Host) callCore(method string, params any) (json.RawMessage, error) {
	if h.session == nil {
		return nil, errors.New("ipc session not attached")
	}
	return h.session.Call(method, params, 30*time.Second)
}

func (h *Host) getExtenderAgent(agentData adaptix.AgentData) (adaptix.ExtenderAgent, error) {
	h.mu.RLock()
	ext, ok := h.activeAgents[agentData.Id]
	mod := h.agentModules[agentData.Name]
	h.mu.RUnlock()
	if ok && ext != nil {
		return ext, nil
	}
	if mod == nil {
		return nil, fmt.Errorf("agent module '%s' not loaded", agentData.Name)
	}
	ext = mod.GetExtender()
	if ext == nil {
		return nil, fmt.Errorf("agent '%s' returned nil extender", agentData.Name)
	}
	if agentData.Id != "" {
		h.mu.Lock()
		h.activeAgents[agentData.Id] = ext
		h.mu.Unlock()
	}
	return ext, nil
}

func (h *Host) getOrCreateTunnelPipe(channelID uint32) *pipePair {
	h.pipesMu.Lock()
	defer h.pipesMu.Unlock()
	if p, ok := h.tunnelPipes[channelID]; ok {
		return p
	}
	p := newPipePair()
	h.tunnelPipes[channelID] = p
	go h.pumpTunnelPipe(channelID, p)
	return p
}

func (h *Host) pumpTunnelPipe(channelID uint32, p *pipePair) {
	buf := make([]byte, 0x8000)
	for {
		n, err := p.prTun.Read(buf)
		if n > 0 && h.session != nil {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			_ = h.session.SendTunnelFrame(channelID, ipc.StreamOpData, chunk)
		}
		if err != nil {
			if h.session != nil {
				_ = h.session.SendTunnelFrame(channelID, ipc.StreamOpClose, nil)
			}
			h.pipesMu.Lock()
			delete(h.tunnelPipes, channelID)
			h.pipesMu.Unlock()
			p.closeAll()
			return
		}
	}
}

func (h *Host) getOrCreateTerminalPipe(terminalID string) *pipePair {
	h.pipesMu.Lock()
	defer h.pipesMu.Unlock()
	if p, ok := h.terminalPipes[terminalID]; ok {
		return p
	}
	p := newPipePair()
	h.terminalPipes[terminalID] = p
	go h.pumpTerminalPipe(terminalID, p)
	return p
}

func (h *Host) pumpTerminalPipe(terminalID string, p *pipePair) {
	buf := make([]byte, 0x8000)
	for {
		n, err := p.prTun.Read(buf)
		if n > 0 && h.session != nil {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			_ = h.session.SendTerminalFrame(terminalID, ipc.StreamOpData, chunk)
		}
		if err != nil {
			if h.session != nil {
				_ = h.session.SendTerminalFrame(terminalID, ipc.StreamOpClose, nil)
			}
			h.pipesMu.Lock()
			delete(h.terminalPipes, terminalID)
			h.pipesMu.Unlock()
			p.closeAll()
			return
		}
	}
}

// ---- ipc.Handler implementation ----

func (h *Host) HandleTunnelFrame(channelID uint32, op uint32, payload []byte) {
	switch op {
	case ipc.StreamOpData:
		h.pipesMu.RLock()
		p := h.tunnelPipes[channelID]
		h.pipesMu.RUnlock()
		if p != nil {
			_, _ = p.pwSrv.Write(payload)
		}
	case ipc.StreamOpClose, ipc.StreamOpHalt:
		h.pipesMu.Lock()
		p, ok := h.tunnelPipes[channelID]
		if ok {
			delete(h.tunnelPipes, channelID)
		}
		h.pipesMu.Unlock()
		if p != nil {
			p.closeAll()
		}
	}
}

func (h *Host) HandleTerminalFrame(terminalID string, op uint32, data []byte) {
	switch op {
	case ipc.StreamOpData:
		h.pipesMu.RLock()
		p := h.terminalPipes[terminalID]
		h.pipesMu.RUnlock()
		if p != nil {
			_, _ = p.pwSrv.Write(data)
		}
	case ipc.StreamOpClose, ipc.StreamOpHalt:
		h.pipesMu.Lock()
		p, ok := h.terminalPipes[terminalID]
		if ok {
			delete(h.terminalPipes, terminalID)
		}
		h.pipesMu.Unlock()
		if p != nil {
			p.closeAll()
		}
	}
}

func (h *Host) HandleHttpProxy(req *ipc.HttpProxyRequest) (*ipc.HttpProxyResponse, error) {
	key := strings.ToUpper(req.Meta.Method) + ":" + req.Meta.Path
	h.routesMu.RLock()
	var rh routeHandler
	var ok bool
	if req.Meta.Public {
		rh, ok = h.publicRoutes[key]
	} else {
		rh, ok = h.authRoutes[key]
	}
	h.routesMu.RUnlock()

	if !ok {
		return &ipc.HttpProxyResponse{
			Meta: ipc.HttpProxyResponseMeta{Status: 404, Headers: map[string][]string{}},
			Body: []byte("dynamic route not found"),
		}, nil
	}

	if rh.publicSimple != nil {
		status, body := rh.publicSimple(req.Body)
		return &ipc.HttpProxyResponse{
			Meta: ipc.HttpProxyResponseMeta{Status: uint16(status), Headers: map[string][]string{}},
			Body: body,
		}, nil
	}
	if rh.authedSimple != nil {
		status, body := rh.authedSimple(req.Meta.Username, req.Body)
		return &ipc.HttpProxyResponse{
			Meta: ipc.HttpProxyResponseMeta{Status: uint16(status), Headers: map[string][]string{}},
			Body: body,
		}, nil
	}

	target := req.Meta.Path
	if req.Meta.Query != "" {
		target += "?" + req.Meta.Query
	}
	httpReq, err := http.NewRequest(req.Meta.Method, target, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	for k, vals := range req.Meta.Headers {
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	if rh.publicRaw != nil {
		rh.publicRaw(rec, httpReq)
	} else if rh.authedRaw != nil {
		rh.authedRaw(rec, httpReq, req.Meta.Username)
	}

	respHdrs := make(map[string][]string, len(rec.Header()))
	for k, v := range rec.Header() {
		respHdrs[k] = append([]string(nil), v...)
	}
	return &ipc.HttpProxyResponse{
		Meta: ipc.HttpProxyResponseMeta{
			Status:  uint16(rec.Code),
			Headers: respHdrs,
		},
		Body: rec.Body.Bytes(),
	}, nil
}

func (h *Host) HandleRPC(method string, raw json.RawMessage) (any, int, error) {
	switch method {
	case "Extender.LoadPlugins":
		var p struct {
			Extenders   []string `json:"extenders"`
			ListenerDir string   `json:"listener_dir"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		if p.ListenerDir != "" {
			h.listenerDir = p.ListenerDir
		}
		loaded := h.loadPlugins(p.Extenders)
		return map[string]any{"loaded": loaded}, 0, nil

	case "Extender.ListenerCreateAndStart":
		var p struct {
			ListenerName string `json:"listener_name"`
			ConfigType   string `json:"config_type"`
			Config       string `json:"config"`
			CustomData   string `json:"custom_data"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		mod := h.listenerModules[p.ConfigType]
		h.mu.RUnlock()
		if mod == nil {
			return nil, -32004, fmt.Errorf("listener module '%s' not found", p.ConfigType)
		}
		customBytes, _ := base64.StdEncoding.DecodeString(p.CustomData)
		ext, ldata, outCustom, err := mod.Create(p.ListenerName, p.Config, customBytes)
		if err != nil {
			return nil, -32000, err
		}
		h.mu.Lock()
		h.activeListeners[p.ListenerName] = ext
		h.mu.Unlock()
		if err := ext.Start(); err != nil {
			ldata.Status = "Stopped"
			log.Printf("listener %s start warning: %v", p.ListenerName, err)
		} else {
			ldata.Status = "Listen"
		}
		return map[string]any{
			"listener_data": ldata,
			"custom_data":   base64.StdEncoding.EncodeToString(outCustom),
		}, 0, nil

	case "Extender.ListenerEdit":
		var p struct {
			ListenerName string `json:"listener_name"`
			Config       string `json:"config"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		ext := h.activeListeners[p.ListenerName]
		h.mu.RUnlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		ldata, outCustom, err := ext.Edit(p.Config)
		if err != nil {
			return nil, -32000, err
		}
		return map[string]any{
			"listener_data": ldata,
			"custom_data":   base64.StdEncoding.EncodeToString(outCustom),
		}, 0, nil

	case "Extender.ListenerStop":
		var p struct {
			ListenerName string `json:"listener_name"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.Lock()
		ext := h.activeListeners[p.ListenerName]
		delete(h.activeListeners, p.ListenerName)
		h.mu.Unlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		if err := ext.Stop(); err != nil {
			return nil, -32000, err
		}
		return map[string]any{"ok": true}, 0, nil

	case "Extender.ListenerPause":
		var p struct {
			ListenerName string `json:"listener_name"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		ext := h.activeListeners[p.ListenerName]
		h.mu.RUnlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		if err := ext.Stop(); err != nil {
			return nil, -32000, err
		}
		return map[string]any{"ok": true}, 0, nil

	case "Extender.ListenerResume":
		var p struct {
			ListenerName string `json:"listener_name"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		ext := h.activeListeners[p.ListenerName]
		h.mu.RUnlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		if err := ext.Start(); err != nil {
			return nil, -32000, err
		}
		return map[string]any{"ok": true}, 0, nil

	case "Extender.ListenerGetProfile":
		var p struct {
			ListenerName string `json:"listener_name"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		ext := h.activeListeners[p.ListenerName]
		h.mu.RUnlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		prof, err := ext.GetProfile()
		if err != nil {
			return nil, -32000, err
		}
		return map[string]any{"profile": base64.StdEncoding.EncodeToString(prof)}, 0, nil

	case "Extender.ListenerInternalHandler":
		var p struct {
			ListenerName string `json:"listener_name"`
			Data         string `json:"data"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		ext := h.activeListeners[p.ListenerName]
		h.mu.RUnlock()
		if ext == nil {
			return nil, -32004, fmt.Errorf("listener '%s' not active", p.ListenerName)
		}
		b, _ := base64.StdEncoding.DecodeString(p.Data)
		res, err := ext.InternalHandler(b)
		if err != nil {
			return nil, -32000, err
		}
		return map[string]any{"result": res}, 0, nil

	case "Extender.AgentGenerate":
		var p struct {
			AgentName string              `json:"agent_name"`
			Profile   adaptix.BuildProfile `json:"profile"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		mod := h.agentModules[p.AgentName]
		h.mu.RUnlock()
		if mod == nil {
			return nil, -32004, fmt.Errorf("agent module '%s' not found", p.AgentName)
		}
		profiles, err := mod.GenerateProfiles(p.Profile)
		if err != nil {
			return nil, -32000, err
		}
		payload, filename, err := mod.BuildPayload(p.Profile, profiles)
		if p.Profile.BuilderId != "" {
			h.ts.TsAgentBuildClose(p.Profile.BuilderId)
		}
		if err != nil {
			return nil, -32000, err
		}
		return map[string]any{
			"payload":  base64.StdEncoding.EncodeToString(payload),
			"filename": filename,
		}, 0, nil

	case "Extender.AgentCreate":
		var p struct {
			AgentName string `json:"agent_name"`
			AgentID   string `json:"agent_id"`
			Beat      string `json:"beat"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		mod := h.agentModules[p.AgentName]
		h.mu.RUnlock()
		if mod == nil {
			return nil, -32004, fmt.Errorf("agent module '%s' not found", p.AgentName)
		}
		beat, _ := base64.StdEncoding.DecodeString(p.Beat)
		ad, extAgent, err := mod.CreateAgent(beat)
		if err != nil {
			return nil, -32000, err
		}
		if ad.Id == "" {
			ad.Id = p.AgentID
		}
		h.mu.Lock()
		h.activeAgents[ad.Id] = extAgent
		h.mu.Unlock()
		return map[string]any{"agent_data": ad}, 0, nil

	case "Extender.AgentProcessData":
		var p struct {
			AgentData adaptix.AgentData `json:"agent_data"`
			BodyData  string            `json:"body_data"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		body, _ := base64.StdEncoding.DecodeString(p.BodyData)
		decrypted, err := ext.Decrypt(body, p.AgentData.SessionKey)
		if err != nil {
			// Some agents handle decryption inside ProcessData when key is inside body
			decrypted = body
		}
		if err := ext.ProcessData(p.AgentData, decrypted); err != nil {
			return nil, -32000, err
		}
		return map[string]any{"ok": true}, 0, nil

	case "Extender.AgentPackTasks":
		var p struct {
			AgentData adaptix.AgentData  `json:"agent_data"`
			Tasks     []adaptix.TaskData `json:"tasks"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		packed, err := ext.PackTasks(p.AgentData, p.Tasks)
		if err != nil {
			return nil, -32000, err
		}
		enc, err := ext.Encrypt(packed, p.AgentData.SessionKey)
		if err != nil {
			enc = packed
		}
		return map[string]any{"data": base64.StdEncoding.EncodeToString(enc)}, 0, nil

	case "Extender.AgentCreateCommand":
		var p struct {
			AgentName string            `json:"agent_name"`
			AgentData adaptix.AgentData `json:"agent_data"`
			Args      map[string]any    `json:"args"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		if p.AgentData.Name == "" {
			p.AgentData.Name = p.AgentName
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		td, msg, err := ext.CreateCommand(p.AgentData, p.Args)
		if err != nil {
			return nil, -32000, err
		}
		return map[string]any{"task_data": td, "console_message": msg}, 0, nil

	case "Extender.TunnelConnectTCP", "Extender.TunnelConnectUDP":
		var p struct {
			AgentData   adaptix.AgentData `json:"agent_data"`
			ChannelID   int               `json:"channel_id"`
			TunnelType  int               `json:"tunnel_type"`
			AddressType int               `json:"address_type"`
			Address     string            `json:"address"`
			Port        int               `json:"port"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		cb := ext.TunnelCallbacks()
		var td adaptix.TaskData
		if method == "Extender.TunnelConnectUDP" && cb.ConnectUDP != nil {
			td = cb.ConnectUDP(p.ChannelID, p.TunnelType, p.AddressType, p.Address, p.Port)
		} else if cb.ConnectTCP != nil {
			td = cb.ConnectTCP(p.ChannelID, p.TunnelType, p.AddressType, p.Address, p.Port)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TunnelWriteTCP", "Extender.TunnelWriteUDP":
		var p struct {
			AgentData adaptix.AgentData `json:"agent_data"`
			ChannelID int               `json:"channel_id"`
			Data      string            `json:"data"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		b, _ := base64.StdEncoding.DecodeString(p.Data)
		cb := ext.TunnelCallbacks()
		var td adaptix.TaskData
		if method == "Extender.TunnelWriteUDP" && cb.WriteUDP != nil {
			td = cb.WriteUDP(p.ChannelID, b)
		} else if cb.WriteTCP != nil {
			td = cb.WriteTCP(p.ChannelID, b)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TunnelClose":
		var p struct {
			AgentData adaptix.AgentData `json:"agent_data"`
			ChannelID int               `json:"channel_id"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		var td adaptix.TaskData
		if cb := ext.TunnelCallbacks(); cb.Close != nil {
			td = cb.Close(p.ChannelID)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TunnelReverse":
		var p struct {
			AgentData adaptix.AgentData `json:"agent_data"`
			TunnelID  int               `json:"tunnel_id"`
			Port      int               `json:"port"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		var td adaptix.TaskData
		if cb := ext.TunnelCallbacks(); cb.Reverse != nil {
			td = cb.Reverse(p.TunnelID, p.Port)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TerminalStart":
		var p struct {
			AgentData  adaptix.AgentData `json:"agent_data"`
			TerminalID int               `json:"terminal_id"`
			Program    string            `json:"program"`
			SizeH      int               `json:"size_h"`
			SizeW      int               `json:"size_w"`
			OemCP      int               `json:"oem_cp"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		var td adaptix.TaskData
		if cb := ext.TerminalCallbacks(); cb.Start != nil {
			td = cb.Start(p.TerminalID, p.Program, p.SizeH, p.SizeW, p.OemCP)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TerminalWrite":
		var p struct {
			AgentData  adaptix.AgentData `json:"agent_data"`
			TerminalID int               `json:"terminal_id"`
			OemCP      int               `json:"oem_cp"`
			Data       string            `json:"data"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		b, _ := base64.StdEncoding.DecodeString(p.Data)
		var td adaptix.TaskData
		if cb := ext.TerminalCallbacks(); cb.Write != nil {
			td = cb.Write(p.TerminalID, p.OemCP, b)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.TerminalClose":
		var p struct {
			AgentData  adaptix.AgentData `json:"agent_data"`
			TerminalID int               `json:"terminal_id"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		ext, err := h.getExtenderAgent(p.AgentData)
		if err != nil {
			return nil, -32004, err
		}
		var td adaptix.TaskData
		if cb := ext.TerminalCallbacks(); cb.Close != nil {
			td = cb.Close(p.TerminalID)
		}
		return map[string]any{"task_data": td}, 0, nil

	case "Extender.ServiceLoad":
		var p struct {
			ConfigPath string `json:"config_path"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		data, err := os.ReadFile(p.ConfigPath)
		if err != nil {
			return nil, -32000, err
		}
		h.loadService(p.ConfigPath, data)
		return map[string]any{"ok": true}, 0, nil

	case "Extender.ServiceUnload":
		var p struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.Lock()
		delete(h.serviceModules, p.Service)
		h.mu.Unlock()
		_ = h.ts.TsServiceUnreg(p.Service)
		return map[string]any{"ok": true}, 0, nil

	case "Extender.ServiceCall":
		var p struct {
			Service  string `json:"service"`
			Operator string `json:"operator"`
			Function string `json:"function"`
			Args     string `json:"args"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.mu.RLock()
		svc := h.serviceModules[p.Service]
		h.mu.RUnlock()
		if svc == nil {
			return nil, -32004, fmt.Errorf("service '%s' not found", p.Service)
		}
		svc.Call(p.Operator, p.Function, p.Args)
		return map[string]any{"ok": true}, 0, nil

	case "Event.InvokeHook":
		var p struct {
			HookID string `json:"hook_id"`
			Event  any    `json:"event"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, -32602, err
		}
		h.hooksMu.RLock()
		fn := h.hooks[p.HookID]
		h.hooksMu.RUnlock()
		if fn != nil {
			if err := fn(p.Event); err != nil {
				return nil, -32000, err
			}
		}
		return map[string]any{"ok": true}, 0, nil

	default:
		return nil, -32601, fmt.Errorf("unknown sidecar method: %s", method)
	}
}

func (h *Host) loadPlugins(paths []string) int {
	loaded := 0
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("plugin config %s not found: %v", path, err)
			continue
		}
		var m map[string]any
		if err := yaml.Unmarshal(data, &m); err != nil {
			log.Printf("parse %s failed: %v", path, err)
			continue
		}
		extType, _ := m["extender_type"].(string)
		switch extType {
		case "listener":
			if h.loadListener(path, data) {
				loaded++
			}
		case "agent":
			if h.loadAgent(path, data) {
				loaded++
			}
		case "service":
			if h.loadService(path, data) {
				loaded++
			}
		default:
			log.Printf("unknown extender_type %q in %s", extType, path)
		}
	}
	return loaded
}

func (h *Host) loadListener(configPath string, data []byte) bool {
	var cfg ExConfigListener
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Printf("listener config %s: %v", configPath, err)
		return false
	}
	pluginPath := filepath.Join(filepath.Dir(configPath), cfg.ExtenderFile)
	pl, err := openListenerPlugin(pluginPath, h.ts, filepath.Dir(pluginPath), h.listenerDir)
	if err != nil {
		log.Printf("open listener %s: %v", pluginPath, err)
		return false
	}
	axBytes, _ := os.ReadFile(filepath.Join(filepath.Dir(configPath), cfg.AxFile))
	if err := h.ts.TsListenerReg(map[string]any{
		"name":          cfg.ListenerName,
		"listener_type": cfg.ListenerType,
		"protocol":      cfg.Protocol,
		"ax":            string(axBytes),
	}); err != nil {
		log.Printf("register listener %s: %v", cfg.ListenerName, err)
		return false
	}
	h.mu.Lock()
	h.listenerModules[cfg.ListenerName] = pl
	h.mu.Unlock()
	return true
}

func (h *Host) loadAgent(configPath string, data []byte) bool {
	var cfg ExConfigAgent
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Printf("agent config %s: %v", configPath, err)
		return false
	}
	pluginPath := filepath.Join(filepath.Dir(configPath), cfg.ExtenderFile)
	pl, err := openAgentPlugin(pluginPath, h.ts, filepath.Dir(pluginPath), cfg.AgentWatermark)
	if err != nil {
		log.Printf("open agent %s: %v", pluginPath, err)
		return false
	}
	axBytes, _ := os.ReadFile(filepath.Join(filepath.Dir(configPath), cfg.AxFile))
	if err := h.ts.TsAgentReg(map[string]any{
		"name":            cfg.AgentName,
		"watermark":       cfg.AgentWatermark,
		"ax":              string(axBytes),
		"listeners":       cfg.Listeners,
		"multi_listeners": cfg.MultiListeners,
	}); err != nil {
		log.Printf("register agent %s: %v", cfg.AgentName, err)
		return false
	}
	h.mu.Lock()
	h.agentModules[cfg.AgentName] = pl
	h.mu.Unlock()
	return true
}

func (h *Host) loadService(configPath string, data []byte) bool {
	var cfg ExConfigService
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Printf("service config %s: %v", configPath, err)
		return false
	}
	pluginPath := filepath.Join(filepath.Dir(configPath), cfg.ExtenderFile)
	pl, err := openServicePlugin(pluginPath, h.ts, filepath.Dir(pluginPath), cfg.ServiceConfig)
	if err != nil {
		log.Printf("open service %s: %v", pluginPath, err)
		return false
	}
	var axStr string
	if cfg.AxFile != "" {
		axBytes, _ := os.ReadFile(filepath.Join(filepath.Dir(configPath), cfg.AxFile))
		axStr = string(axBytes)
	}
	if err := h.ts.TsServiceReg(map[string]any{
		"name": cfg.ServiceName,
		"ax":   axStr,
	}); err != nil {
		log.Printf("register service %s: %v", cfg.ServiceName, err)
		return false
	}
	h.mu.Lock()
	h.serviceModules[cfg.ServiceName] = pl
	h.mu.Unlock()
	return true
}
