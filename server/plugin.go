package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/pluginapi"
)

type configuration struct {
	EnableExternalBinary bool
	FerrilintBinaryPath  string
}

type Plugin struct {
	plugin.MattermostPlugin
	client *pluginapi.Client
	botID  string
	mu     sync.RWMutex
	config *configuration
}

func (p *Plugin) getConfig() *configuration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.config == nil {
		return &configuration{}
	}
	c := *p.config
	return &c
}

func (p *Plugin) OnConfigurationChange() error {
	var c configuration
	if err := p.API.LoadPluginConfiguration(&c); err != nil {
		return err
	}
	p.mu.Lock()
	p.config = &c
	p.mu.Unlock()
	return nil
}

func (p *Plugin) OnActivate() error {
	p.client = pluginapi.NewClient(p.API, p.Driver)
	botID, err := p.client.Bot.EnsureBot(&model.Bot{
		Username:    "ferrilint-bot",
		DisplayName: "ferrilint",
		Description: "RPM spec auditing in-channel, by SimoesCTT.",
	}, pluginapi.ProfileImagePath("assets/icon.png"))
	if err != nil {
		return fmt.Errorf("ensure bot: %w", err)
	}
	p.botID = botID
	return p.API.RegisterCommand(&model.Command{
		Trigger:          "ferrilint",
		DisplayName:      "ferrilint",
		Description:      "Audit RPM spec text in-channel",
		AutoComplete:     true,
		AutoCompleteDesc: "Audit an RPM spec: /ferrilint audit <spec text>",
		AutoCompleteHint: "audit <spec text> | version | help",
	})
}

const ferrilintHelp = "#### ferrilint\n" +
	"- `/ferrilint audit <spec text>` — audit pasted RPM spec text, findings posted in-channel.\n" +
	"- `/ferrilint version` — show the configured ferrilint binary version (admin-enabled).\n" +
	"- `/ferrilint help` — this text."

func (p *Plugin) ExecuteCommand(_ *plugin.Context, args *model.CommandArgs) (*model.CommandResponse, *model.AppError) {
	rest := strings.TrimSpace(strings.TrimPrefix(args.Command, "/ferrilint"))
	sub, payload, _ := strings.Cut(rest, " ")
	switch strings.ToLower(sub) {
	case "", "help":
		return ephemeral(ferrilintHelp), nil
	case "audit":
		spec := stripCodeFence(payload)
		if spec == "" {
			// Allow `/ferrilint <spec>` with no subcommand.
			spec = stripCodeFence(rest)
			if !strings.Contains(spec, "\n") && !strings.Contains(spec, ":") {
				return ephemeral("Paste spec text after `/ferrilint audit`."), nil
			}
		}
		if len(spec) > maxCommandInput {
			return ephemeral("Spec text too large (32 KiB cap)."), nil
		}
		return inChannel(truncate(formatSpecReport(auditSpec(spec)), 12000)), nil
	case "version":
		cfg := p.getConfig()
		if !cfg.EnableExternalBinary {
			return ephemeral("External ferrilint binary is disabled by the admin."), nil
		}
		out, err := runVersionBinary(cfg.FerrilintBinaryPath)
		if err != nil {
			return ephemeral("ferrilint binary error: " + err.Error()), nil
		}
		return ephemeral("```\n" + truncate(out, 2000) + "\n```"), nil
	default:
		// Treat the whole payload as spec text.
		spec := stripCodeFence(rest)
		if len(spec) > maxCommandInput {
			return ephemeral("Spec text too large (32 KiB cap)."), nil
		}
		return inChannel(truncate(formatSpecReport(auditSpec(spec)), 12000)), nil
	}
}

// runVersionBinary runs `<binary> --version` with no shell and a hard timeout.
func runVersionBinary(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return "", fmt.Errorf("binary path must be absolute and configured by an admin")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("binary not found at configured path")
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("configured path is not an executable file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("timed out after 5s")
	}
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("exit error: %v", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func main() { plugin.ClientMain(&Plugin{}) }
