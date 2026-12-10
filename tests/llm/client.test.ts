import { describe, it, expect, vi, afterEach } from "vitest";
import {
  resolveModel,
  createLLMClient,
  isLLMProvider,
  hasProviderCredentials,
  requiredApiKeyEnv,
  providerDisplayName,
  ORCAROUTER_BASE_URL,
  ORCAROUTER_ENV_KEY,
  NODECODE_BASE_URL,
  NODECODE_ENV_KEY,
  NODECODE_DEFAULT_MODEL,
} from "../../src/llm/client.js";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("isLLMProvider", () => {
  it("accepts anthropic, orcarouter, and nodecode", () => {
    expect(isLLMProvider("anthropic")).toBe(true);
    expect(isLLMProvider("orcarouter")).toBe(true);
    expect(isLLMProvider("nodecode")).toBe(true);
  });

  it("rejects unknown provider names", () => {
    expect(isLLMProvider("unknown")).toBe(false);
    expect(isLLMProvider("")).toBe(false);
  });
});

describe("requiredApiKeyEnv", () => {
  it("returns the matching API key environment variable for each provider", () => {
    expect(requiredApiKeyEnv("anthropic")).toBe("ANTHROPIC_API_KEY");
    expect(requiredApiKeyEnv("orcarouter")).toBe(ORCAROUTER_ENV_KEY);
    expect(requiredApiKeyEnv("nodecode")).toBe(NODECODE_ENV_KEY);
  });
});

describe("hasProviderCredentials", () => {
  it("accepts either ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN for anthropic", () => {
    expect(hasProviderCredentials("anthropic", {})).toBe(false);
    expect(hasProviderCredentials("anthropic", { ANTHROPIC_API_KEY: "sk-ant-1" })).toBe(true);
    expect(hasProviderCredentials("anthropic", { ANTHROPIC_AUTH_TOKEN: "tok-1" })).toBe(true);
  });

  it("requires provider-specific keys for orcarouter and nodecode", () => {
    expect(hasProviderCredentials("orcarouter", { ANTHROPIC_AUTH_TOKEN: "tok-1" })).toBe(false);
    expect(hasProviderCredentials("orcarouter", { [ORCAROUTER_ENV_KEY]: "sk-orca-1" })).toBe(true);
    expect(hasProviderCredentials("nodecode", { ANTHROPIC_AUTH_TOKEN: "tok-1" })).toBe(false);
    expect(hasProviderCredentials("nodecode", { [NODECODE_ENV_KEY]: "sk-nc-1" })).toBe(true);
  });
});

describe("providerDisplayName", () => {
  it("returns display labels for supported providers", () => {
    expect(providerDisplayName("anthropic")).toBe("Claude Opus");
    expect(providerDisplayName("orcarouter")).toBe("OrcaRouter");
    expect(providerDisplayName("nodecode")).toBe("Nodecode Cyber v1");
  });
});

describe("resolveModel", () => {
  it("maps the current default models to their gateway ids", () => {
    expect(resolveModel("orcarouter", "claude-opus-5")).toBe("anthropic/claude-opus-5");
    expect(resolveModel("orcarouter", "claude-sonnet-5")).toBe("anthropic/claude-sonnet-5");
  });

  it("returns the default model for the anthropic provider", () => {
    expect(resolveModel("anthropic", "claude-opus-4-6")).toBe("claude-opus-4-6");
    expect(resolveModel("anthropic", "claude-sonnet-4-5-20250929")).toBe(
      "claude-sonnet-4-5-20250929"
    );
  });

  it("maps known models to namespaced OrcaRouter ids", () => {
    expect(resolveModel("orcarouter", "claude-opus-4-6")).toBe(
      "anthropic/claude-opus-4.6"
    );
    expect(resolveModel("orcarouter", "claude-sonnet-4-5-20250929")).toBe(
      "anthropic/claude-sonnet-4.5"
    );
  });

  it("falls back to the anthropic/ prefix for unmapped models on orcarouter", () => {
    expect(resolveModel("orcarouter", "claude-custom-model")).toBe(
      "anthropic/claude-custom-model"
    );
  });

  it("keeps an already namespaced model id on orcarouter", () => {
    expect(resolveModel("orcarouter", "openai/gpt-5")).toBe("openai/gpt-5");
  });

  it("maps default Claude models to nodecode-cyber-v1 for the nodecode provider", () => {
    expect(resolveModel("nodecode", "claude-opus-5")).toBe(NODECODE_DEFAULT_MODEL);
    expect(resolveModel("nodecode", "claude-sonnet-5")).toBe(NODECODE_DEFAULT_MODEL);
    expect(resolveModel("nodecode", "claude-opus-4-6")).toBe(NODECODE_DEFAULT_MODEL);
    expect(resolveModel("nodecode", "claude-sonnet-4-5-20250929")).toBe(
      NODECODE_DEFAULT_MODEL
    );
  });

  it("keeps explicit nodecode-* model ids and falls back on bare prefix", () => {
    expect(resolveModel("nodecode", "nodecode-cyber-v1")).toBe("nodecode-cyber-v1");
    expect(resolveModel("nodecode", "nodecode-")).toBe(NODECODE_DEFAULT_MODEL);
  });
});

describe("createLLMClient", () => {
  it("points the client at the OrcaRouter base URL for the orcarouter provider", () => {
    vi.stubEnv(ORCAROUTER_ENV_KEY, "sk-orca-test-123");
    const client = createLLMClient("orcarouter") as any;
    expect(client.baseURL).toBe(ORCAROUTER_BASE_URL);
  });

  it("uses the ORCAROUTER_API_KEY for the orcarouter provider", () => {
    vi.stubEnv(ORCAROUTER_ENV_KEY, "sk-orca-test-123");
    const client = createLLMClient("orcarouter") as any;
    expect(client.apiKey).toBe("sk-orca-test-123");
  });

  it("points the client at the Nodecode base URL and uses NODECODE_API_KEY", () => {
    vi.stubEnv(NODECODE_ENV_KEY, "sk-nc-test-123");
    vi.stubEnv("ANTHROPIC_AUTH_TOKEN", "should-not-leak");
    const client = createLLMClient("nodecode") as any;
    expect(client.baseURL).toBe(NODECODE_BASE_URL);
    expect(client.apiKey).toBe("sk-nc-test-123");
    expect(client.authToken).toBeNull();
  });
});
