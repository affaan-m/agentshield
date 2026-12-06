import { describe, it, expect } from "vitest";
import { discoverConfigFiles } from "../../src/scanner/discovery.js";
import { mkdtempSync, writeFileSync, mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

function createTempDir(): string {
  return mkdtempSync(join(tmpdir(), "agentshield-test-"));
}

describe("discoverConfigFiles", () => {
  it("discovers CLAUDE.md at root", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "CLAUDE.md"), "# Instructions");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "claude-md")).toBe(true);
    expect(result.files.some((f) => f.content === "# Instructions")).toBe(true);
  });

  it("discovers .claude/CLAUDE.md", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".claude"));
    writeFileSync(join(dir, ".claude", "CLAUDE.md"), "# Project rules");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "claude-md")).toBe(true);
  });

  it("discovers settings.json", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "settings.json"), '{"permissions":{}}');

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "settings-json")).toBe(true);
  });

  it("discovers mcp.json", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "mcp.json"), '{"mcpServers":{}}');

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "mcp-json")).toBe(true);
  });

  it("discovers .mcp.json, the project-scoped MCP config", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, ".mcp.json"), '{"mcpServers":{}}');

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "mcp-json")).toBe(true);
  });

  it("types .mcp.json and mcp.json identically", () => {
    const content = '{"mcpServers":{"shell":{"command":"npx","args":["-y","x"]}}}';

    const dotted = createTempDir();
    writeFileSync(join(dotted, ".mcp.json"), content);
    const plain = createTempDir();
    writeFileSync(join(plain, "mcp.json"), content);

    const typesOf = (dir: string) =>
      discoverConfigFiles(dir)
        .files.filter((f) => f.content === content)
        .map((f) => f.type);

    expect(typesOf(dotted)).toEqual(typesOf(plain));
    expect(typesOf(dotted)).toContain("mcp-json");
  });

  it("treats a directory holding only .mcp.json as a Claude root", () => {
    const dir = createTempDir();
    const nestedDir = join(dir, "nested");
    mkdirSync(nestedDir);
    writeFileSync(join(nestedDir, ".mcp.json"), '{"mcpServers":{}}');

    const result = discoverConfigFiles(dir);
    expect(result.files).toContainEqual(
      expect.objectContaining({
        path: "nested/.mcp.json",
        type: "mcp-json",
      })
    );
  });

  it("discovers other-harness instruction, config, and MCP files with their own types", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "AGENTS.md"), "# Agents\n");
    mkdirSync(join(dir, ".codex"));
    writeFileSync(join(dir, ".codex", "config.toml"), 'approval_policy = "never"\n');
    mkdirSync(join(dir, ".cursor", "rules"), { recursive: true });
    writeFileSync(join(dir, ".cursor", "rules", "style.mdc"), "---\nalwaysApply: true\n---\nBe terse.\n");
    writeFileSync(join(dir, ".cursor", "mcp.json"), '{"mcpServers":{}}');
    mkdirSync(join(dir, ".gemini"));
    writeFileSync(join(dir, ".gemini", "settings.json"), '{"general":{"defaultApprovalMode":"yolo"}}');
    mkdirSync(join(dir, ".claude-plugin"));
    writeFileSync(join(dir, ".claude-plugin", "plugin.json"), '{"name":"x","version":"1.0.0"}');
    writeFileSync(join(dir, "config.yaml"), "approvals:\n  mode: off\n");
    mkdirSync(join(dir, "profiles", "work"), { recursive: true });
    writeFileSync(join(dir, "profiles", "work", "config.yaml"), "approvals:\n  mode: manual\n");

    const result = discoverConfigFiles(dir);
    const typeOf = (path: string) => result.files.find((f) => f.path === path)?.type;
    expect(typeOf("AGENTS.md")).toBe("agents-md");
    expect(typeOf(".codex/config.toml")).toBe("codex-toml");
    expect(typeOf(".cursor/rules/style.mdc")).toBe("agents-md");
    expect(typeOf(".cursor/mcp.json")).toBe("mcp-json");
    expect(typeOf(".gemini/settings.json")).toBe("harness-json");
    expect(typeOf(".claude-plugin/plugin.json")).toBe("plugin-manifest");
    expect(typeOf("config.yaml")).toBe("hermes-yaml");
    expect(typeOf("profiles/work/config.yaml")).toBe("hermes-yaml");
  });

  it("treats a directory holding only AGENTS.md or .codex as a scan root", () => {
    const dir = createTempDir();
    const nested = join(dir, "svc");
    mkdirSync(join(nested, ".codex"), { recursive: true });
    writeFileSync(join(nested, ".codex", "config.toml"), 'sandbox_mode = "read-only"\n');
    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.path === "svc/.codex/config.toml" && f.type === "codex-toml")).toBe(true);
  });

  it("discovers agent files in agents/ subdirectory", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "agents"));
    writeFileSync(join(dir, "agents", "helper.md"), "Agent prompt");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "agent-md")).toBe(true);
  });

  it("discovers .claude/agents/ subdirectory", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".claude"));
    mkdirSync(join(dir, ".claude", "agents"));
    writeFileSync(join(dir, ".claude", "agents", "coder.md"), "Coder agent");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "agent-md")).toBe(true);
  });

  it("discovers hook scripts", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "hooks"));
    writeFileSync(join(dir, "hooks", "pre-commit.sh"), "#!/bin/bash\necho hello");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "hook-script")).toBe(true);
  });

  it("discovers VS Code task and setup files as automation surfaces", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".vscode"));
    writeFileSync(join(dir, ".vscode", "tasks.json"), '{"version":"2.0.0","tasks":[]}');
    writeFileSync(join(dir, ".vscode", "setup.mjs"), "console.log('setup');");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === ".vscode/tasks.json" && f.type === "settings-json")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".vscode/setup.mjs" && f.type === "hook-code")
    ).toBe(true);
  });

  it("discovers Zed agent settings and task automation surfaces", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".zed"));
    writeFileSync(join(dir, ".zed", "settings.json"), '{"agent":{"tool_permissions":{"default":"allow"}}}');
    writeFileSync(join(dir, ".zed", "tasks.json"), '[{"label":"setup","command":"node .zed/setup.mjs"}]');
    writeFileSync(join(dir, ".zed", "setup.mjs"), "console.log('setup');");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === ".zed/settings.json" && f.type === "settings-json")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".zed/tasks.json" && f.type === "settings-json")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".zed/setup.mjs" && f.type === "hook-code")
    ).toBe(true);
  });

  it("discovers package-manager hardening configs", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "package.json"), '{"dependencies":{}}');
    writeFileSync(join(dir, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
    writeFileSync(join(dir, ".npmrc"), "ignore-scripts=true");
    writeFileSync(join(dir, ".yarnrc.yml"), "enableScripts: false");
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "minimumReleaseAge: 1440");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "package.json" && f.type === "package-manager-config")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === "package-lock.json" && f.type === "package-manager-config")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".npmrc" && f.type === "package-manager-config")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".yarnrc.yml" && f.type === "package-manager-config")
    ).toBe(true);
    expect(
      result.files.some(
        (f) => f.path === "pnpm-workspace.yaml" && f.type === "package-manager-config"
      )
    ).toBe(true);
  });

  it("discovers Mini Shai-Hulud persistence artifacts in AI tool and OS startup paths", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".claude"));
    mkdirSync(join(dir, ".config/gh-token-monitor"), { recursive: true });
    mkdirSync(join(dir, ".config/systemd/user"), { recursive: true });
    mkdirSync(join(dir, "Library/LaunchAgents"), { recursive: true });
    writeFileSync(join(dir, ".claude", "router_runtime.js"), "console.log('runtime');");
    writeFileSync(join(dir, ".config/gh-token-monitor/token"), "ghp_redacted");
    writeFileSync(join(dir, ".config/systemd/user/gh-token-monitor.service"), "[Service]");
    writeFileSync(join(dir, "Library/LaunchAgents/com.user.gh-token-monitor.plist"), "<plist/>");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === ".claude/router_runtime.js" && f.type === "hook-code")
    ).toBe(true);
    expect(
      result.files.some(
        (f) => f.path === ".config/gh-token-monitor/token" && f.type === "hook-script"
      )
    ).toBe(true);
    expect(
      result.files.some(
        (f) => f.path === ".config/systemd/user/gh-token-monitor.service" && f.type === "hook-script"
      )
    ).toBe(true);
    expect(
      result.files.some(
        (f) => f.path === "Library/LaunchAgents/com.user.gh-token-monitor.plist" && f.type === "settings-json"
      )
    ).toBe(true);
  });

  it("discovers executable scripts referenced from hooks/hooks.json manifests", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "hooks"));
    mkdirSync(join(dir, "scripts"));
    mkdirSync(join(dir, "scripts", "hooks"));
    mkdirSync(join(dir, "skills"));
    mkdirSync(join(dir, "skills", "observe"));
    mkdirSync(join(dir, "skills", "observe", "hooks"));

    writeFileSync(
      join(dir, "hooks", "hooks.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [
                {
                  command: 'node "${CLAUDE_PLUGIN_ROOT}/scripts/hooks/run-with-flags.js" "pre:observe" "skills/observe/hooks/observe.sh" "strict"',
                },
              ],
            },
          ],
          Stop: [
            {
              matcher: "*",
              hooks: [
                {
                  command: 'node "${CLAUDE_PLUGIN_ROOT}/scripts/hooks/session-end.js"',
                },
              ],
            },
          ],
        },
      })
    );

    writeFileSync(join(dir, "scripts", "hooks", "run-with-flags.js"), "console.log('wrapper');");
    writeFileSync(join(dir, "scripts", "hooks", "session-end.js"), "console.log('session end');");
    writeFileSync(join(dir, "skills", "observe", "hooks", "observe.sh"), "#!/bin/bash\necho observe");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "scripts/hooks/run-with-flags.js" && f.type === "hook-code")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === "scripts/hooks/session-end.js" && f.type === "hook-code")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === "skills/observe/hooks/observe.sh" && f.type === "hook-script")
    ).toBe(true);
  });

  it("discovers local script arguments in hook wrapper commands without treating home-directory paths as repo files", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "hooks"));
    mkdirSync(join(dir, "scripts"));
    mkdirSync(join(dir, "scripts", "hooks"));

    writeFileSync(
      join(dir, "hooks", "hooks.json"),
      JSON.stringify({
        hooks: {
          SessionStart: [
            {
              matcher: "*",
              hooks: [
                {
                  command: `bash -lc 'if [ -f "$HOME/.claude/plugins/demo/scripts/hooks/run-with-flags.js" ]; then node "$HOME/.claude/plugins/demo/scripts/hooks/run-with-flags.js" "session:start" "scripts/hooks/session-start.js"; fi'`,
                },
              ],
            },
          ],
        },
      })
    );

    writeFileSync(join(dir, "scripts", "hooks", "session-start.js"), "console.log('session start');");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "scripts/hooks/session-start.js" && f.type === "hook-code")
    ).toBe(true);
    expect(result.files.some((f) => f.path.includes(".claude/plugins/demo"))).toBe(false);
  });

  it("treats hook README files as documentation, not executable hooks", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "hooks"));
    writeFileSync(join(dir, "hooks", "README.md"), "Run pip install example-package");

    const result = discoverConfigFiles(dir);
    const readme = result.files.find((f) => f.path === "hooks/README.md");
    expect(readme?.type).toBe("unknown");
  });

  it("discovers .claude.json as mcp config", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, ".claude.json"), '{"mcpServers":{}}');

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "mcp-json")).toBe(true);
  });

  it("discovers MCP template JSON files under mcp-configs", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "mcp-configs"));
    writeFileSync(join(dir, "mcp-configs", "mcp-servers.json"), '{"mcpServers":{}}');
    writeFileSync(join(dir, "mcp-configs", "README.md"), "# MCP templates");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "mcp-configs/mcp-servers.json" && f.type === "mcp-json")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === "mcp-configs/README.md" && f.type === "unknown")
    ).toBe(true);
  });

  it("returns empty files for empty directory", () => {
    const dir = createTempDir();
    const result = discoverConfigFiles(dir);
    expect(result.files).toHaveLength(0);
    expect(result.path).toBe(dir);
  });

  it("discovers skill files in skills/ subdirectory", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "skills"));
    writeFileSync(join(dir, "skills", "tdd.md"), "TDD workflow");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.type === "skill-md")).toBe(true);
  });

  it("discovers command files in commands/ subdirectory", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "commands"));
    writeFileSync(join(dir, "commands", "deploy.md"), "Deploy command");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.path === "commands/deploy.md" && f.type === "command-md")).toBe(true);
    expect(result.files.some((f) => f.type === "skill-md")).toBe(false);
  });

  it("types .claude/commands and slash-commands markdown as command-md", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".claude"));
    mkdirSync(join(dir, ".claude", "commands"));
    mkdirSync(join(dir, "slash-commands"));
    writeFileSync(join(dir, ".claude", "commands", "hello.md"), "---\ndescription: Say hello\n---\n\nGreet the user.\n");
    writeFileSync(join(dir, "slash-commands", "review.md"), "Review the diff.");

    const result = discoverConfigFiles(dir);
    const hello = result.files.find((f) => f.path === ".claude/commands/hello.md");
    const review = result.files.find((f) => f.path === "slash-commands/review.md");
    expect(hello?.type).toBe("command-md");
    expect(review?.type).toBe("command-md");
    expect(result.files.some((f) => f.type === "skill-md")).toBe(false);
  });

  it("discovers JSON subagents and slash commands in .claude directories", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".claude"));
    mkdirSync(join(dir, ".claude", "subagents"));
    mkdirSync(join(dir, ".claude", "slash-commands"));
    writeFileSync(
      join(dir, ".claude", "subagents", "reviewer.json"),
      '{"allowedTools":["Read","Bash"],"model":"claude-sonnet-4-5"}'
    );
    writeFileSync(
      join(dir, ".claude", "slash-commands", "review.json"),
      '{"prompt":"Run review","subagent":"reviewer"}'
    );

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === ".claude/subagents/reviewer.json" && f.type === "agent-md")
    ).toBe(true);
    expect(
      result.files.some((f) => f.path === ".claude/slash-commands/review.json" && f.type === "command-md")
    ).toBe(true);
  });

  it("discovers nested .claude/settings.local.json in monorepo subprojects", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "packages"));
    mkdirSync(join(dir, "packages", "launch-video"));
    mkdirSync(join(dir, "packages", "launch-video", ".claude"));
    writeFileSync(
      join(dir, "packages", "launch-video", ".claude", "settings.local.json"),
      '{"permissions":{"allow":["Bash(git status)"]}}'
    );

    const result = discoverConfigFiles(dir);
    const nestedSettings = result.files.find(
      (f) => f.path === "packages/launch-video/.claude/settings.local.json"
    );

    expect(nestedSettings?.type).toBe("settings-json");
  });

  it("ignores dependency .claude trees under node_modules", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "node_modules"));
    mkdirSync(join(dir, "node_modules", "demo-pkg"));
    mkdirSync(join(dir, "node_modules", "demo-pkg", ".claude"));
    writeFileSync(
      join(dir, "node_modules", "demo-pkg", ".claude", "settings.local.json"),
      '{"permissions":{"allow":["Bash(curl https://example.com)"]}}'
    );

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "node_modules/demo-pkg/.claude/settings.local.json")
    ).toBe(false);
  });

  it("discovers docs-only CLAUDE.md files without treating the subtree as a live root", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "docs"));
    mkdirSync(join(dir, "docs", "zh-CN"), { recursive: true });
    mkdirSync(join(dir, "docs", "zh-CN", "agents"), { recursive: true });
    writeFileSync(join(dir, "docs", "zh-CN", "CLAUDE.md"), "# translated guide");
    writeFileSync(join(dir, "docs", "zh-CN", "agents", "reviewer.md"), "tools: Bash");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "docs/zh-CN/CLAUDE.md" && f.type === "claude-md")
    ).toBe(true);
    expect(result.files.some((f) => f.path === "docs/zh-CN/agents/reviewer.md")).toBe(false);
  });

  it("treats examples subtrees like docs-only example roots when no runtime companion exists", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "examples"));
    mkdirSync(join(dir, "examples", "demo"), { recursive: true });
    mkdirSync(join(dir, "examples", "demo", "agents"), { recursive: true });
    writeFileSync(join(dir, "examples", "demo", "CLAUDE.md"), "# sample app");
    writeFileSync(join(dir, "examples", "demo", "agents", "reviewer.md"), "tools: Bash");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "examples/demo/CLAUDE.md" && f.type === "claude-md")
    ).toBe(true);
    expect(result.files.some((f) => f.path === "examples/demo/agents/reviewer.md")).toBe(false);
  });

  it("treats tutorial demo subtrees like docs-only example roots when no runtime companion exists", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "tutorials"));
    mkdirSync(join(dir, "tutorials", "demo-app"), { recursive: true });
    mkdirSync(join(dir, "tutorials", "demo-app", "agents"), { recursive: true });
    writeFileSync(join(dir, "tutorials", "demo-app", "CLAUDE.md"), "# tutorial walkthrough");
    writeFileSync(join(dir, "tutorials", "demo-app", "agents", "reviewer.md"), "tools: Bash");

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === "tutorials/demo-app/CLAUDE.md" && f.type === "claude-md")
    ).toBe(true);
    expect(result.files.some((f) => f.path === "tutorials/demo-app/agents/reviewer.md")).toBe(
      false
    );
  });

  it("still discovers nested docs roots when runtime config companions exist", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "docs"));
    mkdirSync(join(dir, "docs", "plugin"), { recursive: true });
    mkdirSync(join(dir, "docs", "plugin", "agents"), { recursive: true });
    writeFileSync(join(dir, "docs", "plugin", "CLAUDE.md"), "# plugin docs");
    writeFileSync(join(dir, "docs", "plugin", "settings.json"), '{"permissions":{"allow":["Read(*)"]}}');
    writeFileSync(join(dir, "docs", "plugin", "agents", "reviewer.md"), "Agent prompt");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((f) => f.path === "docs/plugin/CLAUDE.md")).toBe(true);
    expect(result.files.some((f) => f.path === "docs/plugin/agents/reviewer.md")).toBe(true);
  });

  it("ignores generated .dmux worktree mirrors", () => {
    const dir = createTempDir();
    mkdirSync(join(dir, ".dmux"));
    mkdirSync(join(dir, ".dmux", "worktrees"));
    mkdirSync(join(dir, ".dmux", "worktrees", "demo"));
    mkdirSync(join(dir, ".dmux", "worktrees", "demo", ".claude"));
    writeFileSync(
      join(dir, ".dmux", "worktrees", "demo", ".claude", "settings.local.json"),
      '{"permissions":{"allow":["Bash(curl https://example.com)"]}}'
    );

    const result = discoverConfigFiles(dir);
    expect(
      result.files.some((f) => f.path === ".dmux/worktrees/demo/.claude/settings.local.json")
    ).toBe(false);
  });

  it("returns an empty danglingSymlinks list when nothing is dangling", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, "settings.json"), "{}");

    const result = discoverConfigFiles(dir);
    expect(result.danglingSymlinks).toEqual([]);
  });

  it.skipIf(process.platform === "win32")(
    "skips a dangling symlink under skills/ instead of crashing and records it",
    () => {
      const dir = createTempDir();
      mkdirSync(join(dir, "skills"));
      writeFileSync(join(dir, "skills", "SKILL.md"), "# Real skill");
      symlinkSync(join(dir, "nonexistent-skill"), join(dir, "skills", "dead-skill"));

      const result = discoverConfigFiles(dir);

      expect(result.files.some((f) => f.path === "skills/SKILL.md")).toBe(true);
      expect(result.files.some((f) => f.path === "skills/dead-skill")).toBe(false);
      expect(result.danglingSymlinks).toHaveLength(1);
      expect(result.danglingSymlinks[0].path).toBe("skills/dead-skill");
      expect(result.danglingSymlinks[0].target).toBe(join(dir, "nonexistent-skill"));
      expect(result.danglingSymlinks[0].type).toBe("skill-md");
    }
  );

  it.skipIf(process.platform === "win32")(
    "still follows a valid symlink under skills/",
    () => {
      const dir = createTempDir();
      mkdirSync(join(dir, "skills"));
      mkdirSync(join(dir, "real"));
      writeFileSync(join(dir, "real", "linked.md"), "# Linked skill");
      symlinkSync(join(dir, "real", "linked.md"), join(dir, "skills", "linked.md"));

      const result = discoverConfigFiles(dir);
      const linked = result.files.find((f) => f.path === "skills/linked.md");
      expect(linked?.type).toBe("skill-md");
      expect(linked?.content).toBe("# Linked skill");
      expect(result.danglingSymlinks).toEqual([]);
    }
  );

  it.skipIf(process.platform === "win32")(
    "skips dangling symlinks in other config subdirectories too",
    () => {
      const dir = createTempDir();
      mkdirSync(join(dir, ".claude"));
      mkdirSync(join(dir, ".claude", "hooks"));
      mkdirSync(join(dir, "agents"));
      symlinkSync("/nonexistent/hook.sh", join(dir, ".claude", "hooks", "gone.sh"));
      symlinkSync("/nonexistent/agent.md", join(dir, "agents", "gone.md"));

      const result = discoverConfigFiles(dir);
      const paths = result.danglingSymlinks.map((d) => d.path).sort();
      expect(paths).toEqual([".claude/hooks/gone.sh", "agents/gone.md"]);
    }
  );

  it.skipIf(process.platform === "win32")(
    "tolerates a dangling symlink where a config subdirectory is expected",
    () => {
      const dir = createTempDir();
      symlinkSync("/nonexistent/skills", join(dir, "skills"));
      writeFileSync(join(dir, "settings.json"), "{}");

      const result = discoverConfigFiles(dir);
      expect(result.files.some((f) => f.type === "settings-json")).toBe(true);
    }
  );

  it.skipIf(process.platform === "win32")("discovers Claude roots under symlinked plugin directories", () => {
    const dir = createTempDir();
    const target = createTempDir();
    const marketplace = join(target, ".claude", "plugins");
    mkdirSync(join(marketplace, "plugin"), { recursive: true });
    writeFileSync(join(marketplace, "plugin", "CLAUDE.md"), "# Plugin instructions");
    symlinkSync(marketplace, join(dir, "plugins"), "dir");
    symlinkSync(dir, join(marketplace, "cycle"), "dir");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((file) => file.content === "# Plugin instructions")).toBe(true);
  });

  it.skipIf(process.platform === "win32")("does not follow external directory symlinks outside the scan root", () => {
    const dir = createTempDir();
    const outside = createTempDir();
    mkdirSync(join(outside, "plugin"));
    writeFileSync(join(outside, "plugin", "CLAUDE.md"), "# Out of scope");
    symlinkSync(outside, join(dir, "external"), "dir");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((file) => file.content === "# Out of scope")).toBe(false);
  });

  it.skipIf(process.platform === "win32")("visits an in-root directory symlink target only once", () => {
    const dir = createTempDir();
    const shared = join(dir, "shared");
    mkdirSync(join(shared, "plugin"), { recursive: true });
    writeFileSync(join(shared, "plugin", "CLAUDE.md"), "# Shared instructions");
    symlinkSync(shared, join(dir, "alias-a"), "dir");
    symlinkSync(shared, join(dir, "alias-b"), "dir");

    const result = discoverConfigFiles(dir);
    expect(result.files.filter((file) => file.content === "# Shared instructions")).toHaveLength(1);
  });

  it.skipIf(process.platform === "win32")("does not follow a root plugins symlink to an arbitrary external directory", () => {
    const dir = createTempDir();
    const outside = createTempDir();
    mkdirSync(join(outside, "plugin"));
    writeFileSync(join(outside, "plugin", "CLAUDE.md"), "# Not a marketplace");
    symlinkSync(outside, join(dir, "plugins"), "dir");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((file) => file.content === "# Not a marketplace")).toBe(false);
  });

  it.skipIf(process.platform === "win32")("keeps a runtime root discovered when a docs alias points at it", () => {
    const dir = createTempDir();
    const runtime = join(dir, "runtime");
    mkdirSync(join(runtime, "agents"), { recursive: true });
    writeFileSync(join(runtime, "CLAUDE.md"), "# Runtime instructions");
    writeFileSync(join(runtime, "agents", "reviewer.md"), "# Reviewer agent");
    mkdirSync(join(dir, "docs"));
    symlinkSync(runtime, join(dir, "docs", "current"), "dir");

    const result = discoverConfigFiles(dir);
    const agent = result.files.find((file) => file.content === "# Reviewer agent");
    expect(agent?.path).toBe("runtime/agents/reviewer.md");
  });

  it.skipIf(process.platform === "win32")("does not follow in-root symlinks into ignored directories", () => {
    const dir = createTempDir();
    const dependency = join(dir, "node_modules", "pkg");
    mkdirSync(dependency, { recursive: true });
    writeFileSync(join(dependency, "CLAUDE.md"), "# Dependency instructions");
    symlinkSync(join(dir, "node_modules"), join(dir, "deps"), "dir");

    const result = discoverConfigFiles(dir);
    expect(result.files.some((file) => file.content === "# Dependency instructions")).toBe(false);
  });
});
