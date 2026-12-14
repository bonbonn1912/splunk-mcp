import type { Config } from "./config.js";

export const MODES = ["eco", "full"] as const;
export type Mode = (typeof MODES)[number];

export const profiles = {
  eco: { rows: 10, chars: 8000, raw: 300, fields: 15, examples: 2 },
  full: { rows: 100, chars: 40000, raw: 2000, fields: 50, examples: 5 },
} as const;

/** Request-local limits. A mode switch never changes the job or server defaults. */
export function limitsFor(config: Config, mode: Mode = config.defaultMode) {
  const profile = profiles[mode];
  return { ...profile, chars: Math.min(profile.chars, config.maxOutputChars) };
}

export type Limits = ReturnType<typeof limitsFor>;
