import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { SplunkMcpError } from "./errors.js";
import { profiles } from "./mode.js";
import type { Redactor } from "./redact.js";

export type Row = Record<string, unknown>;

/** Removes Splunk-internal fields and shortens _raw after any redaction. */
export function cleanRow(row: Row, fields?: string[], rawLimit: number = profiles.full.raw): Row {
  const out: Row = {};
  const wanted = fields && fields.length > 0 ? new Set(fields) : undefined;
  for (const [k, v] of Object.entries(row)) {
    if (wanted) {
      if (!wanted.has(k)) continue;
    } else if (k.startsWith("_") && k !== "_time" && k !== "_raw") {
      continue;
    }
    if (k === "_raw" && typeof v === "string" && v.length > rawLimit) {
      out[k] = `${v.slice(0, rawLimit)}… [${v.length - rawLimit} more chars]`;
    } else {
      out[k] = v;
    }
  }
  return out;
}

export interface Payload {
  data: unknown;
  /** Zero-based source positions for rows that survived filtering. Never serialized. */
  positions?: readonly number[];
  meta?: Record<string, unknown>;
  hint?: string;
  /** Only server-generated job identifiers may bypass content redaction. */
  controlDataKeys?: readonly "sid"[];
}

let redactor: Redactor | undefined;

/** Every successful tool result passes through ok(), so this covers all tools. */
export function setRedactor(r: Redactor | undefined): void {
  redactor = r;
}

/** Apply the configured redactor to a complete value (including its two-pass scan). */
export function applyRedaction<T>(value: T): T {
  return redactor ? redactor.apply(value) : value;
}

const CONTROL_META_KEYS = ["sid", "environment", "offset", "next_offset", "count", "total"] as const;

/** Redact content together, while preserving the server's paging/job controls. */
function sanitizePayload(payload: Payload): Payload {
  if (!redactor) return payload;
  const meta = { ...(payload.meta ?? {}) };
  const controlMeta: Record<string, unknown> = {};
  for (const key of CONTROL_META_KEYS) {
    if (!Object.hasOwn(meta, key)) continue;
    controlMeta[key] = meta[key];
    delete meta[key];
  }
  // Only the server's metadata link embeds the complete search. A data row's
  // own web_url field remains ordinary content and is still redacted.
  delete meta.web_url;
  let data = payload.data;
  const controlData: Record<string, unknown> = {};
  if (payload.controlDataKeys && data && typeof data === "object" && !Array.isArray(data)) {
    const obj = { ...(data as Record<string, unknown>) };
    for (const key of payload.controlDataKeys) {
      if (!Object.hasOwn(obj, key)) continue;
      controlData[key] = obj[key];
      delete obj[key];
    }
    data = obj;
  }
  // The tuple keeps envelope names out of the key blacklist and still learns
  // sensitive values across data, metadata and hints in the same two passes.
  const [safeData, safeMeta, safeHint] = redactor.apply([data, meta, payload.hint] as const);
  return {
    data: Object.keys(controlData).length > 0 ? { ...(safeData as Record<string, unknown>), ...controlData } : safeData,
    meta: { ...safeMeta, ...controlMeta },
    hint: safeHint,
  };
}

/** Largest prefix that fits, measured after JSON escaping and metadata updates. */
function prefixLength(length: number, fits: (n: number) => boolean): number {
  let lo = 0;
  let hi = length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** Keep object keys and job controls intact. Nested lists lose whole entries. */
function fitObject(obj: Row, render: () => string, maxChars: number, preserve: readonly string[] = []): string {
  const values = Object.entries(obj)
    .filter(([k, v]) => !preserve.includes(k) && (typeof v === "string" || Array.isArray(v)))
    .map(([k, v]) => ({ k, value: v as string | unknown[], size: JSON.stringify(v).length }))
    .sort((a, b) => b.size - a.size);
  for (const { k, value } of values) {
    const take = (n: number) => {
      obj[k] = typeof value === "string" ? value.slice(0, n) + "…" : value.slice(0, n);
    };
    take(0);
    if (render().length > maxChars) continue;
    const n = prefixLength(value.length, (length) => {
      take(length);
      return render().length <= maxChars;
    });
    take(n);
    break;
  }
  return render();
}

/** Never silently strip search metadata from a successful result. */
function tooLarge(meta: Row, maxChars: number, code = "OUTPUT_TOO_LARGE"): CallToolResult {
  const error = { code, message: "Output too large. Request less data or use full mode." };
  const controls = { sid: meta.sid, environment: meta.environment, offset: meta.offset };
  let text = JSON.stringify({ ok: false, error, meta: controls });
  if (text.length > maxChars) {
    error.message = "Output too large.";
    text = JSON.stringify({ ok: false, error, meta: { sid: meta.sid } });
  }
  if (text.length > maxChars) text = JSON.stringify({ ok: false, error });
  return { content: [{ type: "text", text }], isError: true };
}

export function ok(payload: Payload, maxChars: number, truncationHint?: string): CallToolResult {
  const sanitized = sanitizePayload(payload);
  let data = sanitized.data;
  const meta: Row = { ...sanitized.meta };
  let hint = typeof sanitized.hint === "string" ? sanitized.hint : undefined;
  const render = () => JSON.stringify({ ok: true, data, meta, ...(hint ? { hint } : {}) });

  let text = render();
  if (text.length > maxChars && Array.isArray(data)) {
    const rows = data;
    const nextOffset = meta.next_offset;
    meta.truncated = true;
    hint = applyRedaction(truncationHint ?? "Size limit. Narrow the request or use full mode.");
    const take = (n: number) => {
      data = rows.slice(0, n);
      meta.count = n;
      meta.dropped_for_size = rows.length - n;
      if (typeof meta.offset === "number") {
        // Positions refer to the unfiltered Splunk page, including blocked rows.
        if (n === rows.length) meta.next_offset = nextOffset;
        else if (n > 0) meta.next_offset = meta.offset + (payload.positions?.[n] ?? n);
        else delete meta.next_offset;
      }
    };
    const n = prefixLength(rows.length, (length) => {
      take(length);
      return render().length <= maxChars;
    });
    take(n);
    if (n === 0 && rows.length > 0 && typeof meta.offset === "number") {
      hint = applyRedaction("First row too large. Request fewer fields or use full mode. Do not repeat this page.");
      delete meta.next_offset;
    }
    text = render();
  } else if (text.length > maxChars && typeof data === "object" && data !== null) {
    const obj = { ...(data as Row) };
    data = obj;
    meta.truncated = true;
    hint = applyRedaction(truncationHint ?? "Size limit. Some values were shortened.");
    text = fitObject(obj, render, maxChars, payload.controlDataKeys);
  }
  if (text.length > maxChars) {
    const sid = payload.controlDataKeys && (data as Row)?.sid;
    return tooLarge(sid ? { ...meta, sid } : meta, maxChars);
  }
  return { content: [{ type: "text", text }] };
}

export function fail(err: unknown, maxChars: number = profiles.full.chars): CallToolResult {
  const known = err instanceof SplunkMcpError ? err : undefined;
  const code = known?.code ?? "INTERNAL";
  const sanitized = sanitizePayload({
    data: {
      message: err instanceof Error ? err.message : String(err),
      ...(known?.splunkMessages.length ? { splunk_messages: known.splunkMessages } : {}),
    },
    meta: known?.meta,
    hint: known?.hint,
  });
  const error = sanitized.data as Row;
  const meta = { ...sanitized.meta };
  let hint = sanitized.hint;
  const render = () => JSON.stringify({
    ok: false,
    error: { code, ...error },
    ...(Object.keys(meta).length ? { meta } : {}),
    ...(hint ? { hint } : {}),
  });
  let text = render();
  if (text.length > maxChars) {
    meta.truncated = true;
    hint = undefined;
    text = fitObject(error, render, maxChars);
    if (text.length > maxChars) return tooLarge(meta, maxChars, code);
  }
  return { content: [{ type: "text", text }], isError: true };
}

/** Splunk epoch seconds (number or string) to ISO 8601; passes other values through. */
export function isoTime(v: unknown): unknown {
  const n = typeof v === "string" ? Number(v) : v;
  if (typeof n === "number" && Number.isFinite(n) && n > 0) return new Date(n * 1000).toISOString();
  return v ?? null;
}

export function contains(haystack: string, needle?: string): boolean {
  return !needle || haystack.toLowerCase().includes(needle.toLowerCase());
}
