import type { Provider } from "./api";

export interface ProviderInfo {
  value: Provider;
  /** Saved with each analysis; `Provider::id` in llm.rs. */
  id: string;
  label: string;
  baseUrl: string;
  /** Shown until the provider's own list is loaded. The first one is the default. */
  models: string[];
  keyUrl?: string;
}

export const PROVIDERS: ProviderInfo[] = [
  {
    value: "anthropic",
    id: "anthropic",
    label: "Anthropic (Claude)",
    baseUrl: "https://api.anthropic.com",
    models: ["claude-opus-5-5", "claude-fable-5-2", "claude-sonnet-5-5", "claude-haiku-5-5"],
    keyUrl: "platform.claude.com/settings/keys",
  },
  {
    value: "open_ai",
    id: "openai",
    label: "OpenAI (GPT)",
    baseUrl: "https://api.openai.com/v1",
    models: ["gpt-6.2-sol", "gpt-6.3-astra", "gpt-6.1-terra", "gpt-6-luna"],
    keyUrl: "platform.openai.com/api-keys",
  },
  {
    value: "gemini",
    id: "gemini",
    label: "Google Gemini",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    models: ["gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash", "gemini-3.5-flash-lite"],
    keyUrl: "aistudio.google.com/apikey",
  },
  {
    value: "open_router",
    id: "openrouter",
    label: "OpenRouter (many models, one key)",
    baseUrl: "https://openrouter.ai/api/v1",
    models: [
      "anthropic/claude-opus-5.5",
      "openai/gpt-6.2-sol",
      "google/gemini-4-hydrogen",
      "deepseek/deepseek-v4-pro",
      "qwen/qwen4-max",
    ],
    keyUrl: "openrouter.ai/keys",
  },
  {
    value: "groq",
    id: "groq",
    label: "Groq",
    baseUrl: "https://api.groq.com/openai/v1",
    models: ["openai/gpt-oss-120b", "openai/gpt-oss-20b"],
    keyUrl: "console.groq.com/keys",
  },
  {
    value: "mistral",
    id: "mistral",
    label: "Mistral",
    baseUrl: "https://api.mistral.ai/v1",
    models: ["mistral-large-4-0"],
    keyUrl: "console.mistral.ai/api-keys",
  },
  {
    value: "deep_seek",
    id: "deepseek",
    label: "DeepSeek",
    baseUrl: "https://api.deepseek.com",
    models: ["deepseek-v4-pro", "deepseek-flash"],
    keyUrl: "platform.deepseek.com/api_keys",
  },
  {
    value: "xai",
    id: "xai",
    label: "xAI (Grok)",
    baseUrl: "https://api.x.ai/v1",
    models: ["grok-4.7", "grok-4.3"],
    keyUrl: "console.x.ai",
  },
  { value: "ollama", id: "ollama", label: "Ollama (local, offline)", baseUrl: "http://localhost:11434", models: [] },
  {
    value: "open_ai_compatible",
    id: "openai-compatible",
    label: "Other (OpenAI-compatible API)",
    baseUrl: "https://api.example.com/v1",
    models: [],
  },
];

export function providerInfo(value: Provider): ProviderInfo {
  return PROVIDERS.find((p) => p.value === value) ?? PROVIDERS[0];
}

/** Label for the id saved with an analysis. */
export function providerLabel(id: string): string {
  return PROVIDERS.find((p) => p.id === id)?.label ?? id;
}
