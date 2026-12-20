package extender

import (
	"adaptix-extender-host/internal/ipc"
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/Adaptix-Framework/axc2"
)

// SidecarTeamserver implements every Teamserver method signature expected by
// all 24 AdaptixServer .so plugins so plugin.Open InitPlugin(ts, ...) type
// assertions succeed without modifying any plugin binary.
type SidecarTeamserver struct {
	host *Host
}

// ---- Registration ----

func (ts *SidecarTeamserver) TsListenerReg(info any) error {
	_, err := ts.host.callCore("TsListenerReg", info)
	return err
}

func (ts *SidecarTeamserver) TsListenerRegByName(listenerName string) (string, error) {
	raw, err := ts.host.callCore("TsListenerRegByName", map[string]any{"listener_name": listenerName})
	if err != nil {
		return "", err
	}
	var out struct {
		RegName string `json:"reg_name"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.RegName, nil
}

func (ts *SidecarTeamserver) TsAgentReg(info any) error {
	_, err := ts.host.callCore("TsAgentReg", info)
	return err
}

func (ts *SidecarTeamserver) TsServiceReg(info any) error {
	_, err := ts.host.callCore("TsServiceReg", info)
	return err
}

func (ts *SidecarTeamserver) TsServiceUnreg(serviceName string) error {
	_, err := ts.host.callCore("TsServiceUnreg", map[string]any{"service_name": serviceName})
	return err
}

// ---- Listener internal ----

func (ts *SidecarTeamserver) TsListenerInteralHandler(watermark string, data []byte) (string, error) {
	raw, err := ts.host.callCore("TsListenerInteralHandler", map[string]any{
		"watermark": watermark,
		"data":      base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Result string `json:"result"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Result, nil
}

// ---- Agents ----

func (ts *SidecarTeamserver) TsAgentIsExists(agentId string) bool {
	raw, err := ts.host.callCore("TsAgentIsExists", map[string]any{"agent_id": agentId})
	if err != nil {
		return false
	}
	var out struct {
		Exists bool `json:"exists"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Exists
}

func (ts *SidecarTeamserver) TsAgentCreate(agentCrc string, agentId string, beat []byte, listenerName string, ExternalIP string, Async bool) (adaptix.AgentData, error) {
	raw, err := ts.host.callCore("TsAgentCreate", map[string]any{
		"agent_crc":     agentCrc,
		"agent_id":      agentId,
		"beat":          base64.StdEncoding.EncodeToString(beat),
		"listener_name": listenerName,
		"external_ip":   ExternalIP,
		"async":         Async,
	})
	if err != nil {
		return adaptix.AgentData{}, err
	}
	var out struct {
		AgentData adaptix.AgentData `json:"agent_data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return adaptix.AgentData{}, err
	}
	return out.AgentData, nil
}

func (ts *SidecarTeamserver) TsAgentProcessData(agentId string, bodyData []byte) error {
	_, err := ts.host.callCore("TsAgentProcessData", map[string]any{
		"agent_id":  agentId,
		"body_data": base64.StdEncoding.EncodeToString(bodyData),
	})
	return err
}

func (ts *SidecarTeamserver) TsAgentSetTick(agentId string, listenerName string) error {
	_, err := ts.host.callCore("TsAgentSetTick", map[string]any{
		"agent_id":      agentId,
		"listener_name": listenerName,
	})
	return err
}

func (ts *SidecarTeamserver) TsAgentGetHostedAll(agentId string, maxDataSize int) ([]byte, error) {
	raw, err := ts.host.callCore("TsAgentGetHostedAll", map[string]any{
		"agent_id":      agentId,
		"max_data_size": maxDataSize,
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(raw, &out)
	return base64.StdEncoding.DecodeString(out.Data)
}

func (ts *SidecarTeamserver) TsAgentGetHostedTasks(agentId string, maxDataSize int) ([]byte, error) {
	raw, err := ts.host.callCore("TsAgentGetHostedTasks", map[string]any{
		"agent_id":      agentId,
		"max_data_size": maxDataSize,
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(raw, &out)
	return base64.StdEncoding.DecodeString(out.Data)
}

func (ts *SidecarTeamserver) TsAgentUpdateData(newAgentData adaptix.AgentData) error {
	_, err := ts.host.callCore("TsAgentUpdateData", map[string]any{"agent_data": newAgentData})
	return err
}

func (ts *SidecarTeamserver) TsAgentUpdateDataPartial(agentId string, updateData interface{}) error {
	_, err := ts.host.callCore("TsAgentUpdateDataPartial", map[string]any{
		"agent_id":    agentId,
		"update_data": updateData,
	})
	return err
}

func (ts *SidecarTeamserver) TsAgentTerminate(agentId string, terminateTaskId string) error {
	_, err := ts.host.callCore("TsAgentTerminate", map[string]any{
		"agent_id":          agentId,
		"terminate_task_id": terminateTaskId,
	})
	return err
}

func (ts *SidecarTeamserver) TsAgentConsoleOutput(agentId string, messageType int, message string, clearText string, store bool) {
	_, _ = ts.host.callCore("TsAgentConsoleOutput", map[string]any{
		"agent_id":     agentId,
		"message_type": messageType,
		"message":      message,
		"clear_text":   clearText,
		"store":        store,
	})
}

// ---- Agent Build (local process-group execution + streaming logs) ----

func (ts *SidecarTeamserver) TsAgentBuildSyncOnce(agentName string, config string, listenersName []string) ([]byte, string, error) {
	raw, err := ts.host.callCore("TsAgentBuildSyncOnce", map[string]any{
		"agent_name": agentName,
		"config":     config,
		"listeners":  listenersName,
	})
	if err != nil {
		return nil, "", err
	}
	var out struct {
		Payload  string `json:"payload"`
		Filename string `json:"filename"`
	}
	_ = json.Unmarshal(raw, &out)
	b, err := base64.StdEncoding.DecodeString(out.Payload)
	return b, out.Filename, err
}

func (ts *SidecarTeamserver) TsAgentBuildLog(builderId string, status int, message string) error {
	_, err := ts.host.callCore("TsAgentBuildLog", map[string]any{
		"builder_id": builderId,
		"status":     status,
		"message":    message,
	})
	return err
}

func (ts *SidecarTeamserver) TsAgentBuildExecute(builderId string, workingDir string, program string, args ...string) error {
	cmd := exec.Command(program, args...)
	cmd.Dir = workingDir
	configureCmdGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	if builderId != "" {
		ts.host.buildsMu.Lock()
		ts.host.buildProcs[builderId] = append(ts.host.buildProcs[builderId], cmd)
		ts.host.buildsMu.Unlock()
	}

	streamPipe := func(r io.Reader, status int) {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if builderId != "" {
				_ = ts.TsAgentBuildLog(builderId, status, sc.Text())
			}
		}
	}
	done := make(chan struct{}, 2)
	go func() { streamPipe(stdout, adaptix.BUILD_LOG_INFO); done <- struct{}{} }()
	go func() { streamPipe(stderr, adaptix.BUILD_LOG_ERROR); done <- struct{}{} }()
	<-done
	<-done

	return cmd.Wait()
}

func (ts *SidecarTeamserver) TsAgentBuildClose(builderId string) {
	ts.host.buildsMu.Lock()
	cmds := ts.host.buildProcs[builderId]
	delete(ts.host.buildProcs, builderId)
	ts.host.buildsMu.Unlock()
	for _, cmd := range cmds {
		killCmdGroup(cmd)
	}
}

// ---- Tasks & Browser GUI ----

func (ts *SidecarTeamserver) TsTaskCreate(agentId string, cmdline string, client string, taskData adaptix.TaskData) {
	_, _ = ts.host.callCore("TsTaskCreate", map[string]any{
		"agent_id":  agentId,
		"cmdline":   cmdline,
		"client":    client,
		"task_data": taskData,
	})
}

func (ts *SidecarTeamserver) TsTaskUpdate(agentId string, data adaptix.TaskData) {
	_, _ = ts.host.callCore("TsTaskUpdate", map[string]any{
		"agent_id":  agentId,
		"task_data": data,
	})
}

func (ts *SidecarTeamserver) TsTaskGetAvailableAll(agentId string, availableSize int) ([]adaptix.TaskData, error) {
	raw, err := ts.host.callCore("TsTaskGetAvailableAll", map[string]any{
		"agent_id":       agentId,
		"available_size": availableSize,
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Tasks []adaptix.TaskData `json:"tasks"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Tasks, nil
}

func (ts *SidecarTeamserver) TsTaskRunningExists(agentId string, taskId string) bool {
	raw, err := ts.host.callCore("TsTaskRunningExists", map[string]any{
		"agent_id": agentId,
		"task_id":  taskId,
	})
	if err != nil {
		return false
	}
	var out struct {
		Exists bool `json:"exists"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Exists
}

func (ts *SidecarTeamserver) TsClientGuiDisksWindows(taskData adaptix.TaskData, drives []adaptix.ListingDrivesDataWin) {
	_, _ = ts.host.callCore("TsClientGuiDisksWindows", map[string]any{
		"task_data": taskData,
		"drives":    drives,
	})
}

func (ts *SidecarTeamserver) TsClientGuiFilesStatus(taskData adaptix.TaskData) {
	_, _ = ts.host.callCore("TsClientGuiFilesStatus", map[string]any{"task_data": taskData})
}

func (ts *SidecarTeamserver) TsClientGuiFilesWindows(taskData adaptix.TaskData, path string, files []adaptix.ListingFileDataWin) {
	_, _ = ts.host.callCore("TsClientGuiFilesWindows", map[string]any{
		"task_data": taskData,
		"path":      path,
		"files":     files,
	})
}

func (ts *SidecarTeamserver) TsClientGuiFilesUnix(taskData adaptix.TaskData, path string, files []adaptix.ListingFileDataUnix) {
	_, _ = ts.host.callCore("TsClientGuiFilesUnix", map[string]any{
		"task_data": taskData,
		"path":      path,
		"files":     files,
	})
}

func (ts *SidecarTeamserver) TsClientGuiProcessWindows(taskData adaptix.TaskData, process []adaptix.ListingProcessDataWin) {
	_, _ = ts.host.callCore("TsClientGuiProcessWindows", map[string]any{
		"task_data": taskData,
		"process":   process,
	})
}

func (ts *SidecarTeamserver) TsClientGuiProcessUnix(taskData adaptix.TaskData, process []adaptix.ListingProcessDataUnix) {
	_, _ = ts.host.callCore("TsClientGuiProcessUnix", map[string]any{
		"task_data": taskData,
		"process":   process,
	})
}

// ---- Downloads, Screenshots, Pivots ----

func (ts *SidecarTeamserver) TsDownloadAdd(agentId string, fileId string, fileName string, fileSize int64) error {
	_, err := ts.host.callCore("TsDownloadAdd", map[string]any{
		"agent_id":  agentId,
		"file_id":   fileId,
		"file_name": fileName,
		"file_size": fileSize,
	})
	return err
}

func (ts *SidecarTeamserver) TsDownloadUpdate(fileId string, state int, data []byte) error {
	_, err := ts.host.callCore("TsDownloadUpdate", map[string]any{
		"file_id": fileId,
		"state":   state,
		"data":    base64.StdEncoding.EncodeToString(data),
	})
	return err
}

func (ts *SidecarTeamserver) TsDownloadClose(fileId string, reason int) error {
	_, err := ts.host.callCore("TsDownloadClose", map[string]any{
		"file_id": fileId,
		"reason":  reason,
	})
	return err
}

func (ts *SidecarTeamserver) TsDownloadSave(agentId string, fileId string, filename string, content []byte) error {
	_, err := ts.host.callCore("TsDownloadSave", map[string]any{
		"agent_id": agentId,
		"file_id":  fileId,
		"filename": filename,
		"content":  base64.StdEncoding.EncodeToString(content),
	})
	return err
}

func (ts *SidecarTeamserver) TsScreenshotAdd(agentId string, Note string, Content []byte) error {
	_, err := ts.host.callCore("TsScreenshotAdd", map[string]any{
		"agent_id": agentId,
		"note":     Note,
		"content":  base64.StdEncoding.EncodeToString(Content),
	})
	return err
}

func (ts *SidecarTeamserver) TsPivotCreate(pivotId string, pAgentId string, chAgentId string, pivotName string, isRestore bool) error {
	_, err := ts.host.callCore("TsPivotCreate", map[string]any{
		"pivot_id":        pivotId,
		"parent_agent_id": pAgentId,
		"child_agent_id":  chAgentId,
		"pivot_name":      pivotName,
		"is_restore":      isRestore,
	})
	return err
}

func (ts *SidecarTeamserver) TsPivotDelete(pivotId string) error {
	_, err := ts.host.callCore("TsPivotDelete", map[string]any{"pivot_id": pivotId})
	return err
}

func (ts *SidecarTeamserver) TsGetPivotInfoByName(pivotName string) (string, string, string) {
	raw, err := ts.host.callCore("TsGetPivotInfoByName", map[string]any{"pivot_name": pivotName})
	if err != nil {
		return "", "", ""
	}
	var out struct {
		PivotID       string `json:"pivot_id"`
		ParentAgentID string `json:"parent_agent_id"`
		ChildAgentID  string `json:"child_agent_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.PivotID, out.ParentAgentID, out.ChildAgentID
}

func (ts *SidecarTeamserver) TsGetPivotInfoById(pivotId string) (string, string, string) {
	raw, err := ts.host.callCore("TsGetPivotInfoById", map[string]any{"pivot_id": pivotId})
	if err != nil {
		return "", "", ""
	}
	var out struct {
		PivotName     string `json:"pivot_name"`
		ParentAgentID string `json:"parent_agent_id"`
		ChildAgentID  string `json:"child_agent_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.PivotName, out.ParentAgentID, out.ChildAgentID
}

// ---- Extender KV & Services ----

func (ts *SidecarTeamserver) TsExtenderDataSave(extenderName string, key string, data []byte) error {
	_, err := ts.host.callCore("TsExtenderDataSave", map[string]any{
		"extender_name": extenderName,
		"key":           key,
		"value":         base64.StdEncoding.EncodeToString(data),
	})
	return err
}

func (ts *SidecarTeamserver) TsExtenderDataLoad(extenderName string, key string) ([]byte, error) {
	raw, err := ts.host.callCore("TsExtenderDataLoad", map[string]any{
		"extender_name": extenderName,
		"key":           key,
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Found bool   `json:"found"`
		Value string `json:"value"`
	}
	_ = json.Unmarshal(raw, &out)
	if !out.Found {
		return nil, fmt.Errorf("key not found")
	}
	return base64.StdEncoding.DecodeString(out.Value)
}

func (ts *SidecarTeamserver) TsExtenderDataDelete(extenderName string, key string) error {
	_, err := ts.host.callCore("TsExtenderDataDelete", map[string]any{
		"extender_name": extenderName,
		"key":           key,
	})
	return err
}

func (ts *SidecarTeamserver) TsExtenderDataKeys(extenderName string) ([]string, error) {
	raw, err := ts.host.callCore("TsExtenderDataKeys", map[string]any{"extender_name": extenderName})
	if err != nil {
		return nil, err
	}
	var out struct {
		Keys []string `json:"keys"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Keys, nil
}

func (ts *SidecarTeamserver) TsExtenderDataDeleteAll(extenderName string) error {
	_, err := ts.host.callCore("TsExtenderDataDeleteAll", map[string]any{"extender_name": extenderName})
	return err
}

func (ts *SidecarTeamserver) TsServiceSendDataAll(service string, data string) {
	_, _ = ts.host.callCore("TsServiceSendDataAll", map[string]any{
		"service": service,
		"data":    data,
	})
}

func (ts *SidecarTeamserver) TsServiceSendDataClient(operator string, service string, data string) {
	_, _ = ts.host.callCore("TsServiceSendDataClient", map[string]any{
		"operator": operator,
		"service":  service,
		"data":     data,
	})
}

// ---- Dynamic HTTP Endpoints ----

func routeKey(method, path string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + ":" + path
}

func (ts *SidecarTeamserver) TsEndpointRegister(method string, path string, handler func(username string, body []byte) (int, []byte)) error {
	_, err := ts.host.callCore("TsEndpointRegister", map[string]any{
		"method": method,
		"path":   path,
		"raw":    false,
	})
	if err != nil {
		return err
	}
	ts.host.routesMu.Lock()
	ts.host.authRoutes[routeKey(method, path)] = routeHandler{authedSimple: handler}
	ts.host.routesMu.Unlock()
	return nil
}

func (ts *SidecarTeamserver) TsEndpointRegisterRaw(method string, path string, handler func(w http.ResponseWriter, r *http.Request, username string)) error {
	_, err := ts.host.callCore("TsEndpointRegister", map[string]any{
		"method": method,
		"path":   path,
		"raw":    true,
	})
	if err != nil {
		return err
	}
	ts.host.routesMu.Lock()
	ts.host.authRoutes[routeKey(method, path)] = routeHandler{authedRaw: handler}
	ts.host.routesMu.Unlock()
	return nil
}

func (ts *SidecarTeamserver) TsEndpointUnregister(method string, path string) error {
	ts.host.routesMu.Lock()
	delete(ts.host.authRoutes, routeKey(method, path))
	ts.host.routesMu.Unlock()
	_, err := ts.host.callCore("TsEndpointUnregister", map[string]any{
		"method": method,
		"path":   path,
	})
	return err
}

func (ts *SidecarTeamserver) TsEndpointExists(method string, path string) bool {
	ts.host.routesMu.RLock()
	_, ok := ts.host.authRoutes[routeKey(method, path)]
	ts.host.routesMu.RUnlock()
	return ok
}

func (ts *SidecarTeamserver) TsEndpointRegisterPublic(method string, path string, handler func(body []byte) (int, []byte)) error {
	_, err := ts.host.callCore("TsEndpointRegisterPublic", map[string]any{
		"method": method,
		"path":   path,
		"raw":    false,
	})
	if err != nil {
		return err
	}
	ts.host.routesMu.Lock()
	ts.host.publicRoutes[routeKey(method, path)] = routeHandler{publicSimple: handler}
	ts.host.routesMu.Unlock()
	return nil
}

func (ts *SidecarTeamserver) TsEndpointRegisterPublicRaw(method string, path string, handler func(w http.ResponseWriter, r *http.Request)) error {
	_, err := ts.host.callCore("TsEndpointRegisterPublicRaw", map[string]any{
		"method": method,
		"path":   path,
		"raw":    true,
	})
	if err != nil {
		return err
	}
	ts.host.routesMu.Lock()
	ts.host.publicRoutes[routeKey(method, path)] = routeHandler{publicRaw: handler}
	ts.host.routesMu.Unlock()
	return nil
}

func (ts *SidecarTeamserver) TsEndpointUnregisterPublic(method string, path string) error {
	ts.host.routesMu.Lock()
	delete(ts.host.publicRoutes, routeKey(method, path))
	ts.host.routesMu.Unlock()
	_, err := ts.host.callCore("TsEndpointUnregisterPublic", map[string]any{
		"method": method,
		"path":   path,
	})
	return err
}

func (ts *SidecarTeamserver) TsEndpointExistsPublic(method string, path string) bool {
	ts.host.routesMu.RLock()
	_, ok := ts.host.publicRoutes[routeKey(method, path)]
	ts.host.routesMu.RUnlock()
	return ok
}

// ---- Eventing & AxScript Dirs ----

func (ts *SidecarTeamserver) TsEventHookRegister(eventType string, name string, phase int, priority int, handler func(event any) error) string {
	raw, err := ts.host.callCore("TsEventHookRegister", map[string]any{
		"event_type": eventType,
		"name":       name,
		"phase":      phase,
		"priority":   priority,
	})
	if err != nil {
		return ""
	}
	var out struct {
		HookID string `json:"hook_id"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.HookID != "" && handler != nil {
		ts.host.hooksMu.Lock()
		ts.host.hooks[out.HookID] = handler
		ts.host.hooksMu.Unlock()
	}
	return out.HookID
}

func (ts *SidecarTeamserver) TsEventHookUnregisterByName(name string) int {
	raw, err := ts.host.callCore("TsEventHookUnregisterByName", map[string]any{"name": name})
	if err != nil {
		return 0
	}
	var out struct {
		Removed int `json:"removed"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Removed
}

func (ts *SidecarTeamserver) TsAxScriptDirs() []string {
	raw, err := ts.host.callCore("TsAxScriptDirs", map[string]any{})
	if err != nil {
		return nil
	}
	var out struct {
		Dirs []string `json:"dirs"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Dirs
}

// ---- Tunnels & Terminals ----

func (ts *SidecarTeamserver) TsTunnelList() (string, error) {
	raw, err := ts.host.callCore("TsTunnelList", map[string]any{})
	if err != nil {
		return "", err
	}
	var out struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Data, nil
}

func (ts *SidecarTeamserver) TsTunnelCreateSocks4(AgentId string, Info string, Lhost string, Lport int) (string, error) {
	raw, err := ts.host.callCore("TsTunnelCreateSocks4", map[string]any{
		"agent_id": AgentId,
		"info":     Info,
		"lhost":    Lhost,
		"lport":    Lport,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		TunnelID string `json:"tunnel_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TunnelID, nil
}

func (ts *SidecarTeamserver) TsTunnelCreateSocks5(AgentId string, Info string, Lhost string, Lport int, UseAuth bool, Username string, Password string) (string, error) {
	raw, err := ts.host.callCore("TsTunnelCreateSocks5", map[string]any{
		"agent_id": AgentId,
		"info":     Info,
		"lhost":    Lhost,
		"lport":    Lport,
		"use_auth": UseAuth,
		"username": Username,
		"password": Password,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		TunnelID string `json:"tunnel_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TunnelID, nil
}

func (ts *SidecarTeamserver) TsTunnelCreateLportfwd(AgentId string, Info string, Lhost string, Lport int, Thost string, Tport int) (string, error) {
	raw, err := ts.host.callCore("TsTunnelCreateLportfwd", map[string]any{
		"agent_id": AgentId,
		"info":     Info,
		"lhost":    Lhost,
		"lport":    Lport,
		"thost":    Thost,
		"tport":    Tport,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		TunnelID string `json:"tunnel_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TunnelID, nil
}

func (ts *SidecarTeamserver) TsTunnelCreateRportfwd(AgentId string, Info string, Lport int, Thost string, Tport int) (string, error) {
	raw, err := ts.host.callCore("TsTunnelCreateRportfwd", map[string]any{
		"agent_id": AgentId,
		"info":     Info,
		"lport":    Lport,
		"thost":    Thost,
		"tport":    Tport,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		TunnelID string `json:"tunnel_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TunnelID, nil
}

func (ts *SidecarTeamserver) TsTunnelUpdateRportfwd(tunnelId int, result bool) (string, string, error) {
	raw, err := ts.host.callCore("TsTunnelUpdateRportfwd", map[string]any{
		"tunnel_id": tunnelId,
		"result":    result,
	})
	if err != nil {
		return "", "", err
	}
	var out struct {
		TaskID  string `json:"task_id"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TaskID, out.Message, nil
}

func (ts *SidecarTeamserver) TsTunnelStart(TunnelId string) (string, error) {
	raw, err := ts.host.callCore("TsTunnelStart", map[string]any{"tunnel_id": TunnelId})
	if err != nil {
		return "", err
	}
	var out struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.TaskID, nil
}

func (ts *SidecarTeamserver) TsTunnelStop(TunnelId string) error {
	_, err := ts.host.callCore("TsTunnelStop", map[string]any{"tunnel_id": TunnelId})
	return err
}

func (ts *SidecarTeamserver) TsTunnelStopSocks(AgentId string, Port int) {
	_, _ = ts.host.callCore("TsTunnelStopSocks", map[string]any{"agent_id": AgentId, "port": Port})
}

func (ts *SidecarTeamserver) TsTunnelStopLportfwd(AgentId string, Port int) {
	_, _ = ts.host.callCore("TsTunnelStopLportfwd", map[string]any{"agent_id": AgentId, "port": Port})
}

func (ts *SidecarTeamserver) TsTunnelStopRportfwd(AgentId string, Port int) {
	_, _ = ts.host.callCore("TsTunnelStopRportfwd", map[string]any{"agent_id": AgentId, "port": Port})
}

func (ts *SidecarTeamserver) TsTunnelChannelExists(channelId int) bool {
	raw, err := ts.host.callCore("TsTunnelChannelExists", map[string]any{"channel_id": channelId})
	if err != nil {
		return false
	}
	var out struct {
		Exists bool `json:"exists"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Exists
}

func (ts *SidecarTeamserver) TsTunnelGetPipe(AgentId string, channelId int) (*io.PipeReader, *io.PipeWriter, error) {
	p := ts.host.getOrCreateTunnelPipe(uint32(channelId))
	return p.prSrv, p.pwTun, nil
}

func (ts *SidecarTeamserver) TsTunnelConnectionData(channelId int, data []byte) {
	if ts.host.session != nil {
		_ = ts.host.session.SendTunnelFrame(uint32(channelId), ipc.StreamOpData, data)
	}
}

func (ts *SidecarTeamserver) TsTunnelConnectionResume(agentId string, channelId int, ioDirect bool) {
	_, _ = ts.host.callCore("TsTunnelConnectionResume", map[string]any{
		"agent_id":   agentId,
		"channel_id": channelId,
		"io_direct":  ioDirect,
	})
}

func (ts *SidecarTeamserver) TsTunnelConnectionClose(channelId int, writeOnly bool) {
	if !writeOnly {
		ts.host.HandleTunnelFrame(uint32(channelId), ipc.StreamOpClose, nil)
	}
	_, _ = ts.host.callCore("TsTunnelConnectionClose", map[string]any{
		"channel_id": channelId,
		"write_only": writeOnly,
	})
}

func (ts *SidecarTeamserver) TsTunnelPause(channelId int) {
	_, _ = ts.host.callCore("TsTunnelPause", map[string]any{"channel_id": channelId})
}

func (ts *SidecarTeamserver) TsTunnelResume(channelId int) {
	_, _ = ts.host.callCore("TsTunnelResume", map[string]any{"channel_id": channelId})
}

func (ts *SidecarTeamserver) TsTunnelConnectionHalt(channelId int, errorCode byte) {
	ts.host.HandleTunnelFrame(uint32(channelId), ipc.StreamOpClose, nil)
	_, _ = ts.host.callCore("TsTunnelConnectionHalt", map[string]any{
		"channel_id": channelId,
		"error_code": errorCode,
	})
}

func (ts *SidecarTeamserver) TsTunnelConnectionAccept(tunnelId int, channelId int) {
	_, _ = ts.host.callCore("TsTunnelConnectionAccept", map[string]any{
		"tunnel_id":  tunnelId,
		"channel_id": channelId,
	})
}

func (ts *SidecarTeamserver) TsTunnelConnectionAcceptDirect(tunnelId int, channelId int) {
	_, _ = ts.host.callCore("TsTunnelConnectionAcceptDirect", map[string]any{
		"tunnel_id":  tunnelId,
		"channel_id": channelId,
	})
}

func (ts *SidecarTeamserver) TsAgentTerminalCloseChannel(terminalId string, status string) error {
	return ts.TsTerminalConnClose(terminalId, status)
}

func (ts *SidecarTeamserver) TsTerminalConnExists(terminalId string) bool {
	raw, err := ts.host.callCore("TsTerminalConnExists", map[string]any{"terminal_id": terminalId})
	if err != nil {
		return false
	}
	var out struct {
		Exists bool `json:"exists"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Exists
}

func (ts *SidecarTeamserver) TsTerminalGetPipe(AgentId string, terminalId string) (*io.PipeReader, *io.PipeWriter, error) {
	p := ts.host.getOrCreateTerminalPipe(terminalId)
	return p.prSrv, p.pwTun, nil
}

func (ts *SidecarTeamserver) TsTerminalConnResume(agentId string, terminalId string, ioDirect bool) {
	_, _ = ts.host.callCore("TsTerminalConnResume", map[string]any{
		"agent_id":    agentId,
		"terminal_id": terminalId,
		"io_direct":   ioDirect,
	})
}

func (ts *SidecarTeamserver) TsTerminalConnData(terminalId string, data []byte) {
	if ts.host.session != nil {
		_ = ts.host.session.SendTerminalFrame(terminalId, ipc.StreamOpData, data)
	}
}

func (ts *SidecarTeamserver) TsTerminalConnClose(terminalId string, status string) error {
	ts.host.HandleTerminalFrame(terminalId, ipc.StreamOpClose, nil)
	_, err := ts.host.callCore("TsTerminalConnClose", map[string]any{
		"terminal_id": terminalId,
		"status":      status,
	})
	return err
}

// ---- Local zero-RPC Encoding / Win32Error ----

func (ts *SidecarTeamserver) TsConvertCpToUTF8(input string, codePage int) string {
	return ConvertCpToUTF8(input, codePage)
}

func (ts *SidecarTeamserver) TsConvertUTF8toCp(input string, codePage int) string {
	return ConvertUTF8toCp(input, codePage)
}

func (ts *SidecarTeamserver) TsWin32Error(errorCode uint) string {
	return Win32Error(errorCode)
}
