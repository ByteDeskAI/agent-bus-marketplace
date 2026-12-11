import { useState } from 'react';
import { Button, CommandBox, Surface } from '@ryanhelms/ui';

type InstallTab = 'cli' | 'mcp' | 'autoupdate' | 'ui';

export function InstallSnippets({
  slug,
  version,
  repository,
}: {
  slug: string;
  version: string;
  repository: string;
}) {
  const [tab, setTab] = useState<InstallTab>('cli');

  const cliCmd = `agent-bus extension install ${slug}`;
  const cliPinnedCmd = `agent-bus extension install ${slug}@${version}`;
  const directRepoCmd = `agent-bus extension install ${repository}@v${version}`;
  const mcpSnippet = JSON.stringify(
    { tool: 'extension_install', arguments: { spec: slug } },
    null,
    2,
  );
  const autoUpdateCmd = `agent-bus extension auto-update ${slug} minor`;

  return (
    <Surface depth="lit" radius="md" padding="md" className="abm-stack">
      <div className="abm-row abm-row--between">
        <strong>Install & Auto-Update</strong>
        <div className="abm-row">
          <Button
            size="sm"
            variant={tab === 'cli' ? 'primary' : 'secondary'}
            onClick={() => setTab('cli')}
          >
            CLI
          </Button>
          <Button
            size="sm"
            variant={tab === 'mcp' ? 'primary' : 'secondary'}
            onClick={() => setTab('mcp')}
          >
            MCP
          </Button>
          <Button
            size="sm"
            variant={tab === 'autoupdate' ? 'primary' : 'secondary'}
            onClick={() => setTab('autoupdate')}
          >
            Auto-Update
          </Button>
          <Button
            size="sm"
            variant={tab === 'ui' ? 'primary' : 'secondary'}
            onClick={() => setTab('ui')}
          >
            TOC UI
          </Button>
        </div>
      </div>

      {tab === 'cli' && (
        <div className="abm-stack">
          <CommandBox label="Install latest signed release (from official index)" command={cliCmd} prompt="$" />
          <CommandBox label="Install pinned version" command={cliPinnedCmd} prompt="$" />
          <CommandBox label="Direct GitHub Release fallback (v2.4+)" command={directRepoCmd} prompt="$" />
        </div>
      )}

      {tab === 'mcp' && (
        <div className="abm-stack">
          <CommandBox
            label="Invoke via Agent Bus MCP (Claude Code, Codex, Antigravity)"
            command={mcpSnippet}
          />
          <p style={{ margin: 0, fontSize: 12, color: 'var(--text-300)' }}>
            Ask your agent: &ldquo;Install the <code className="abm-mono">{slug}</code> extension on agent-bus.&rdquo;
          </p>
        </div>
      )}

      {tab === 'autoupdate' && (
        <div className="abm-stack">
          <CommandBox
            label="Enable automatic patch & minor updates for this extension"
            command={autoUpdateCmd}
            prompt="$"
          />
          <CommandBox
            label="Or opt in globally across all installed extensions"
            command="agent-bus extension auto-update --global minor"
            prompt="$"
          />
          <p style={{ margin: 0, fontSize: 12, color: 'var(--text-300)' }}>
            Auto-updates are opt-in by default, verify Ed25519 index signatures + SHA-256 checksums,
            pause automatically on capability escalations, and roll back via blue/green swap if handshake fails.
          </p>
        </div>
      )}

      {tab === 'ui' && (
        <div className="abm-stack">
          <p style={{ margin: 0, color: 'var(--text-200)', fontSize: 13 }}>
            In your Agent Bus Operator TOC UI, open the <strong>Extensions</strong> tab, select{' '}
            <strong>Install Extension</strong>, search for <code className="abm-mono">{slug}</code> in the
            synced Marketplace catalog, and click <strong>Install</strong>.
          </p>
        </div>
      )}
    </Surface>
  );
}
