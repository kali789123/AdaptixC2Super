//go:build windows

package extender

import (
	"fmt"

	"github.com/Adaptix-Framework/axc2"
)

func openListenerPlugin(pluginPath string, _ any, _ string, _ string) (adaptix.PluginListener, error) {
	return nil, fmt.Errorf("Go plugin.Open (.so) is unsupported on Windows: %s", pluginPath)
}

func openAgentPlugin(pluginPath string, _ any, _ string, _ string) (adaptix.PluginAgent, error) {
	return nil, fmt.Errorf("Go plugin.Open (.so) is unsupported on Windows: %s", pluginPath)
}

func openServicePlugin(pluginPath string, _ any, _ string, _ string) (adaptix.PluginService, error) {
	return nil, fmt.Errorf("Go plugin.Open (.so) is unsupported on Windows: %s", pluginPath)
}
