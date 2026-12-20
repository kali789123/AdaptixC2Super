//go:build linux || darwin

package extender

import (
	"fmt"
	"plugin"

	"github.com/Adaptix-Framework/axc2"
)

func openListenerPlugin(pluginPath string, ts any, moduleDir string, listenerDir string) (adaptix.PluginListener, error) {
	plug, err := plugin.Open(pluginPath)
	if err != nil {
		return nil, err
	}
	sym, err := plug.Lookup("InitPlugin")
	if err != nil {
		return nil, err
	}
	fn, ok := sym.(func(ts any, moduleDir string, listenerDir string) adaptix.PluginListener)
	if !ok {
		return nil, fmt.Errorf("unexpected InitPlugin signature in %s", pluginPath)
	}
	pl := fn(ts, moduleDir, listenerDir)
	if pl == nil {
		return nil, fmt.Errorf("plugin %s returned nil", pluginPath)
	}
	return pl, nil
}

func openAgentPlugin(pluginPath string, ts any, moduleDir string, watermark string) (adaptix.PluginAgent, error) {
	plug, err := plugin.Open(pluginPath)
	if err != nil {
		return nil, err
	}
	sym, err := plug.Lookup("InitPlugin")
	if err != nil {
		return nil, err
	}
	fn, ok := sym.(func(ts any, moduleDir string, watermark string) adaptix.PluginAgent)
	if !ok {
		return nil, fmt.Errorf("unexpected InitPlugin signature in %s", pluginPath)
	}
	pl := fn(ts, moduleDir, watermark)
	if pl == nil {
		return nil, fmt.Errorf("plugin %s returned nil", pluginPath)
	}
	return pl, nil
}

func openServicePlugin(pluginPath string, ts any, moduleDir string, serviceConfig string) (adaptix.PluginService, error) {
	plug, err := plugin.Open(pluginPath)
	if err != nil {
		return nil, err
	}
	sym, err := plug.Lookup("InitPlugin")
	if err != nil {
		return nil, err
	}
	fn, ok := sym.(func(ts any, moduleDir string, serviceConfig string) adaptix.PluginService)
	if !ok {
		return nil, fmt.Errorf("unexpected InitPlugin signature in %s", pluginPath)
	}
	pl := fn(ts, moduleDir, serviceConfig)
	if pl == nil {
		return nil, fmt.Errorf("plugin %s returned nil", pluginPath)
	}
	return pl, nil
}
