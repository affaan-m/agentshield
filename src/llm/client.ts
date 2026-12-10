import Anthropic from "@anthropic-ai/sdk";

// ─── Provider Configuration ────────────────────────────────
//
// AgentShield's LLM-powered analysis modes (--opus and --injection) talk to an
// Anthropic-compatible Messages API. Besides the default Anthropic endpoint,
// they support:
//
//   - orcarouter: OpenAI/Anthropic-compatible gateway (https://api.orcarouter.ai,
//     ORCAROUTER_API_KEY, namespaced gateway ids such as anthropic/claude-sonnet-5).
//     See https://www.orcarouter.ai
//   - nodecode: Nodecode Cyber v1 Anthropic Messages endpoint
//     (https://api.nodecode.ai, NODECODE_API_KEY, model nodecode-cyber-v1).
//     See https://nodecode.ai/docs/cyber

export type LLMProvider = "anthropic" | "orcarouter" | "nodecode";

export const SUPPORTED_PROVIDERS: ReadonlyArray<LLMProvider> = [
  "anthropic",
  "orcarouter",
  "nodecode",
];

export const ORCAROUTER_BASE_URL = "https://api.orcarouter.ai";
export const ORCAROUTER_ENV_KEY = "ORCAROUTER_API_KEY";

export const NODECODE_BASE_URL = "https://api.nodecode.ai";
export const NODECODE_ENV_KEY = "NODECODE_API_KEY";
export const NODECODE_DEFAULT_MODEL = "nodecode-cyber-v1";

/** Model ids the OrcaRouter gateway exposes for the same Anthropic models
 * AgentShield uses by default. The gateway requires the `anthropic/` prefix. */
const ORCAROUTER_MODELS: Readonly<Record<string, string>> = {
  "claude-opus-5": "anthropic/claude-opus-5",
  "claude-sonnet-5": "anthropic/claude-sonnet-5",
  "claude-opus-4-6": "anthropic/claude-opus-4.6",
  "claude-sonnet-4-5-20250929": "anthropic/claude-sonnet-4.5",
};

/** Return true when a CLI --provider string is a supported LLMProvider. */
export function isLLMProvider(value: string): value is LLMProvider {
  return (SUPPORTED_PROVIDERS as ReadonlyArray<string>).includes(value);
}

/** Return the environment variable required to authenticate a provider. */
export function requiredApiKeyEnv(provider: LLMProvider): string {
  if (provider === "orcarouter") return ORCAROUTER_ENV_KEY;
  if (provider === "nodecode") return NODECODE_ENV_KEY;
  return "ANTHROPIC_API_KEY";
}

/** Return true when credentials for the selected provider are present in env. */
export function hasProviderCredentials(
  provider: LLMProvider,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  if (provider === "anthropic") {
    return Boolean(env.ANTHROPIC_API_KEY || env.ANTHROPIC_AUTH_TOKEN);
  }
  return Boolean(env[requiredApiKeyEnv(provider)]);
}

/** Return the human-readable engine label for --opus reports. */
export function providerDisplayName(provider: LLMProvider): string {
  if (provider === "nodecode") return "Nodecode Cyber v1";
  if (provider === "orcarouter") return "OrcaRouter";
  return "Claude Opus";
}

/** Resolve the model id to send for a given provider. */
export function resolveModel(
  provider: LLMProvider,
  defaultModel: string
): string {
  if (provider === "orcarouter") {
    const mapped = ORCAROUTER_MODELS[defaultModel];
    if (mapped) return mapped;
    // The gateway requires a namespaced id. Assume an unmapped model is an
    // Anthropic model unless the caller already supplied a namespace.
    return defaultModel.includes("/") ? defaultModel : `anthropic/${defaultModel}`;
  }
  if (provider === "nodecode") {
    return defaultModel.startsWith("nodecode-") &&
      defaultModel.length > "nodecode-".length
      ? defaultModel
      : NODECODE_DEFAULT_MODEL;
  }
  return defaultModel;
}

/**
 * Build the Anthropic SDK client for a provider.
 *
 * The default Anthropic provider uses the SDK's standard behavior
 * (ANTHROPIC_API_KEY / ANTHROPIC_BASE_URL). Alternative providers point the
 * client at their Anthropic Messages endpoint and authenticate with their own
 * API key environment variable.
 */
export function createLLMClient(provider: LLMProvider): Anthropic {
  if (provider === "orcarouter") {
    return new Anthropic({
      baseURL: ORCAROUTER_BASE_URL,
      apiKey: process.env[ORCAROUTER_ENV_KEY] ?? "",
    });
  }
  if (provider === "nodecode") {
    return new Anthropic({
      baseURL: NODECODE_BASE_URL,
      apiKey: process.env[NODECODE_ENV_KEY] ?? "",
      authToken: null,
    });
  }
  return new Anthropic();
}
