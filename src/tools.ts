import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { ClientPool, enc, type SplunkClient } from "./client.js";
import { type Config, log } from "./config.js";
import { MODES, limitsFor, profiles, type Limits } from "./mode.js";
import { SplunkMcpError } from "./errors.js";
import { contains, fail, isoTime, ok, type Row } from "./format.js";
import { assertOwnJob, clampRows, createJob, dropBlockedRows, jobResults, jobStatus, runSearch, webUrl } from "./search.js";
import { allowedIndexClause, applyScope, blockedClause, exclusionClauses, hostClause, quote, validateQuery } from "./spl.js";

interface Entry {
  name: string;
  content?: Record<string, unknown>;
  acl?: { app?: string; owner?: string; sharing?: string };
}
interface Feed {
  entry?: Entry[];
  paging?: { total?: number; offset?: number; perPage?: number };
}

type Shape = Record<string, z.ZodType>;
type Ctx = { client: SplunkClient; limits: Limits };

const INDEX_NAME = /^[A-Za-z0-9_*.\-]+$/;

function assertIndexName(index: string): void {
  if (!INDEX_NAME.test(index)) {
    throw new SplunkMcpError("INVALID_ARGUMENT", `Invalid index name: "${index}".`);
  }
}

function truthy(v: unknown): boolean {
  return v === true || v === 1 || v === "1" || v === "true";
}

function sanitizeFilter(filter?: string): string | undefined {
  const f = filter?.replace(/["\\]/g, "").trim();
  return f ? `name="*${f}*"` : undefined;
}

export function registerTools(server: McpServer, config: Config, pool: ClientPool): void {
  const envNames = [...config.environments.keys()] as [string, ...string[]];
  const environment = z.enum(envNames);
  const mode = z.enum(MODES).optional();

  /** Registers a read-only tool that takes `environment` as its first parameter. */
  function tool<S extends Shape>(
    name: string,
    description: string,
    shape: S,
    handler: (args: z.infer<z.ZodObject<S>>, ctx: Ctx) => Promise<CallToolResult>,
  ): void {
    server.registerTool(
      name,
      {
        description,
        inputSchema: { environment, mode, ...shape },
        annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (async (args: any) => {
        const started = Date.now();
        const limits = limitsFor(config, args.mode);
        try {
          const client = pool.get(String(args.environment));
          const result = await handler(args, { client, limits });
          log(`${name} ${client.env.name} ok ${Date.now() - started} ms`);
          return result;
        } catch (err) {
          log(`${name} ${String(args?.environment)} failed ${Date.now() - started} ms: ${err instanceof Error ? err.message : String(err)}`);
          return fail(err, limits.chars);
        }
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      }) as any,
    );
  }

  const maxRows = z.number().int().min(1).optional();
  const offset = z.number().int().min(0).optional();
  const appParam = z.string().optional();
  const anyAppParam = z.string().optional().describe("Default: all apps.");
  const earliestParam = (dflt: string) => z.string().optional().describe(`Default: ${dflt}.`);
  const latestParam = z.string().optional();

  // ---------------------------------------------------------------- 3.0
  server.registerTool(
    "splunk_list_environments",
    {
      description: "List environments, hosts, defaults and exclusions. Ask which to use.",
      inputSchema: { mode },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async (args) =>
      ok(
        {
          data: [...config.environments.values()].map((e) => ({
            name: e.name,
            description: e.description,
            hosts: e.hosts,
            app: e.app,
            default_sourcetype: e.defaultSourcetype ?? null,
            default_index: e.defaultIndex ?? null,
            excluded: exclusionClauses(e),
          })),
          meta: {
            count: config.environments.size,
            session: pool.connection.sessionState,
            pseudonymised: config.redactor !== undefined,
          },
          hint: "Searches are restricted to the selected hosts.",
        },
        limitsFor(config, args.mode).chars,
      ),
  );

  // ---------------------------------------------------------------- 3.1 search
  const scopeShape = {
    sourcetype: z.string().optional(),
    include_excluded: z.boolean().optional().describe("Bypass optional exclusions only."),
  };

  function prepare(
    args: { query: string; earliest?: string; latest?: string; app?: string; sourcetype?: string; include_excluded?: boolean },
    { client }: Ctx,
  ) {
    validateQuery(args.query, client.env, config.redactor);
    if (args.sourcetype) validateQuery(`sourcetype=${quote(args.sourcetype)}`, client.env, config.redactor);
    const scoped = applyScope(args.query, client.env, {
      sourcetype: args.sourcetype,
      includeExcluded: args.include_excluded,
    });
    const earliest = args.earliest ?? config.defaultEarliest;
    const latest = args.latest ?? "now";
    const app = args.app ?? client.env.app;
    return { scoped, earliest, latest, app };
  }

  /** Notes shared by all tools that return search rows. */
  function blockedNote(blocked: number): string | undefined {
    return blocked > 0
      ? `${blocked} row(s) were removed because they refer to a blocked host. Do not try to retrieve them.`
      : undefined;
  }

  tool(
    "splunk_search",
    "Run an SPL event search. Scope is automatic. Prefer stats and select fields. For long searches use splunk_start_search.",
    {
      query: z.string().describe("Example: level=ERROR | stats count by logger"),
      earliest: earliestParam(config.defaultEarliest),
      latest: latestParam,
      max_rows: maxRows,
      app: appParam,
      fields: z.array(z.string()).optional(),
      ...scopeShape,
    },
    async (args, ctx) => {
      const { client, limits } = ctx;
      const { scoped, earliest, latest, app } = prepare(args, ctx);
      const limit = clampRows(args.max_rows, limits.rows, config);
      const { sid, status, rows, fetched, positions, blocked, messages } = await runSearch(client, config, scoped.query, {
        earliest,
        latest,
        app,
        maxRows: limit,
        rawLimit: limits.raw,
        fields: args.fields,
      });
      const truncated = status.result_count > fetched;
      const hints: string[] = [];
      if (truncated && fetched > 0) {
        hints.push("Aggregate or use splunk_get_job_results with meta.sid and meta.next_offset.");
      }
      const note = blockedNote(blocked);
      if (note) hints.push(note);
      if (rows.length === 0 && blocked === 0) {
        hints.push("No results. Check meta.effective_query and the time range.");
      }
      if (earliest === "0" || earliest === "1") hints.push("This was an all-time search, which is expensive.");
      return ok(
        {
          data: rows,
          positions,
          meta: {
            environment: client.env.name,
            sid,
            count: rows.length,
            total: status.result_count,
            offset: 0,
            ...(truncated && fetched > 0 ? { next_offset: fetched } : {}),
            scan_count: status.scan_count,
            run_duration_s: status.run_duration_s,
            earliest,
            latest,
            truncated,
            effective_query: scoped.query,
            hosts: client.env.hosts,
            excluded: scoped.excluded,
            ...(blocked > 0 ? { blocked_rows: blocked } : {}),
            web_url: webUrl(client, config, app, scoped.query, earliest, latest),
            ...(messages.length > 0 ? { splunk_messages: messages } : {}),
          },
          hint: hints.join(" ") || undefined,
        },
        limits.chars,
        "Size limit. Use fewer fields or splunk_get_job_results with meta.sid and meta.next_offset.",
      );
    },
  );

  tool(
    "splunk_start_search",
    "Start an asynchronous SPL search. Poll splunk_get_job_status, then fetch results.",
    {
      query: z.string(),
      earliest: earliestParam(config.defaultEarliest),
      latest: latestParam,
      app: appParam,
      ...scopeShape,
    },
    async (args, ctx) => {
      const { client, limits } = ctx;
      const { scoped, earliest, latest, app } = prepare(args, ctx);
      const sid = await createJob(client, scoped.query, { earliest, latest, app });
      return ok(
        {
          data: { sid },
          controlDataKeys: ["sid"],
          meta: {
            environment: client.env.name,
            earliest,
            latest,
            effective_query: scoped.query,
            hosts: client.env.hosts,
            excluded: scoped.excluded,
            web_url: webUrl(client, config, app, scoped.query, earliest, latest),
          },
          hint: "Poll splunk_get_job_status with this sid until is_done is true, then call splunk_get_job_results.",
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_job_status",
    "Check search progress and completion.",
    { sid: z.string() },
    async ({ sid }, { client, limits }) => {
      const status = await jobStatus(client, sid);
      return ok(
        {
          data: status,
          controlDataKeys: ["sid"],
          meta: { environment: client.env.name },
          hint: status.is_failed
            ? "The job failed. Read messages and fix the query."
            : status.is_done
              ? "Done. Call splunk_get_job_results."
              : "Still running. Check again in a few seconds.",
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_job_results",
    "Read a finished job page or revisit selected rows with mode=full.",
    {
      sid: z.string(),
      offset,
      max_rows: maxRows,
      fields: z.array(z.string()).optional(),
    },
    async (args, { client, limits }) => {
      const status = await jobStatus(client, args.sid);
      if (status.is_failed) {
        throw new SplunkMcpError("JOB_FAILED", `Search job failed: ${status.messages.join(" | ")}`, {
          splunkMessages: status.messages,
        });
      }
      if (!status.is_done) {
        throw new SplunkMcpError("JOB_NOT_DONE", "The job is still running.", {
          meta: { sid: args.sid, done_progress: status.done_progress },
          hint: "Call splunk_get_job_status and wait until is_done is true.",
        });
      }
      const off = args.offset ?? 0;
      const limit = clampRows(args.max_rows, limits.rows, config);
      const { rows, fetched, positions, blocked } = await jobResults(client, args.sid, {
        offset: off,
        count: limit,
        rawLimit: limits.raw,
        fields: args.fields,
        blockedHosts: client.env.blockedHosts,
      });
      const truncated = off + fetched < status.result_count;
      const more = truncated && fetched > 0;
      return ok(
        {
          data: rows,
          positions,
          meta: {
            environment: client.env.name,
            sid: args.sid,
            count: rows.length,
            total: status.result_count,
            offset: off,
            truncated,
            ...(more ? { next_offset: off + fetched } : {}),
            ...(blocked > 0 ? { blocked_rows: blocked } : {}),
          },
          hint:
            [more ? "More results at meta.next_offset." : truncated ? "Empty page. Do not retry this offset." : undefined, blockedNote(blocked)]
              .filter(Boolean)
              .join(" ") || undefined,
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_cancel_job",
    "Cancel a search job in this session.",
    { sid: z.string() },
    async ({ sid }, { client, limits }) => {
      assertOwnJob(sid, client.env.name);
      await client.post(`/services/search/v2/jobs/${enc(sid)}/control`, { action: "cancel" });
      return ok({ data: { sid, cancelled: true }, controlDataKeys: ["sid"], meta: { environment: client.env.name } }, limits.chars);
    },
  );

  tool(
    "splunk_validate_spl",
    "Check local rules and Splunk syntax without running the search.",
    { query: z.string(), app: appParam },
    async (args, { client, limits }) => {
      validateQuery(args.query, client.env, config.redactor);
      const q = applyScope(args.query, client.env).query;
      const app = args.app ?? client.env.app;
      const call = (path: string) =>
        client.get<{ commands?: Array<{ command?: string }> }>(`/servicesNS/-/${enc(app)}/${path}`, {
          q,
          parse_only: true,
        });
      try {
        let res;
        try {
          res = await call("search/v2/parser");
        } catch (err) {
          if (err instanceof SplunkMcpError && err.code === "NOT_FOUND") res = await call("search/parser");
          else throw err;
        }
        return ok(
          {
            data: {
              valid: true,
              commands: (res.commands ?? []).map((c) => c.command).filter(Boolean),
              messages: [],
            },
            meta: { environment: client.env.name, effective_query: q },
          },
          limits.chars,
        );
      } catch (err) {
        if (err instanceof SplunkMcpError && err.code === "SPL_SYNTAX") {
          return ok(
            {
              data: { valid: false, commands: [], messages: err.splunkMessages },
              meta: { environment: client.env.name },
              hint: "Fix the query according to the Splunk messages.",
            },
            limits.chars,
          );
        }
        throw err;
      }
    },
  );

  // ---------------------------------------------------------------- 3.2 discovery
  tool(
    "splunk_list_indexes",
    "Find visible indexes, counts and time coverage.",
    {
      filter: z.string().optional().describe("Substring of the index name."),
      include_internal: z.boolean().optional().describe("Include internal indexes."),
    },
    async (args, { client, limits }) => {
      const res = await client.get<Feed>("/services/data/indexes", { count: 0, datatype: "all" });
      const allowed = new Set(client.env.allowedIndexes.map((x) => x.toLowerCase()));
      const rows = (res.entry ?? [])
        .filter((e) => contains(e.name, args.filter))
        .filter((e) => args.include_internal || !e.name.startsWith("_"))
        .filter((e) => allowed.size === 0 || allowed.has(e.name.toLowerCase()))
        .map((e) => ({
          name: e.name,
          datatype: e.content?.datatype ?? "event",
          total_event_count: Number(e.content?.totalEventCount ?? 0),
          current_size_mb: Number(e.content?.currentDBSizeMB ?? 0),
          min_time: e.content?.minTime ?? null,
          max_time: e.content?.maxTime ?? null,
          disabled: truthy(e.content?.disabled),
        }))
        .sort((a, b) => b.total_event_count - a.total_event_count);
      return ok(
        {
          data: rows,
          meta: { environment: client.env.name, count: rows.length },
          hint: "Next: splunk_list_sourcetypes for an index to see which sourcetypes or hosts send data.",
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_list_sourcetypes",
    "Discover sourcetypes or sources by event count and time range.",
    {
      index: z.string().optional().describe("Defaults to environment or role indexes."),
      kind: z.enum(["sourcetypes", "sources"]).optional(),
      earliest: earliestParam("-7d"),
      max_rows: maxRows,
    },
    async (args, { client, limits }) => {
      const kind = args.kind ?? "sourcetypes";
      const field = kind === "sourcetypes" ? "sourcetype" : "source";
      const index = args.index ?? client.env.defaultIndex;
      if (index) {
        assertIndexName(index);
        const allowed = client.env.allowedIndexes;
        if (allowed.length > 0 && !allowed.some((a) => a.toLowerCase() === index.toLowerCase())) {
          throw new SplunkMcpError("INDEX_NOT_ALLOWED", `Index not allowed in ${client.env.name}: ${index}.`, {
            hint: `Allowed indexes: ${allowed.join(", ")}.`,
          });
        }
      }
      const limit = clampRows(args.max_rows, limits.rows, config);
      // Built by the server, not by the model: an indexed-field query limited to the environment's hosts.
      const where = [allowedIndexClause(client.env), index ? `index=${quote(index)}` : undefined, hostClause(client.env.hosts), client.env.blockedHosts.length > 0 ? blockedClause(client.env.blockedHosts) : undefined]
        .filter(Boolean)
        .join(" ");
      const query = `| tstats count as totalCount min(_time) as firstTime max(_time) as lastTime where ${where} by ${field} | sort - totalCount | head ${limit}`;
      const earliest = args.earliest ?? "-7d";
      const { rows } = await runSearch(client, config, query, {
        earliest,
        latest: "now",
        app: client.env.app,
        maxRows: limit,
        rawLimit: limits.raw,
      });
      const data = rows.map((r) => ({
        name: r[field] ?? null,
        total_count: Number(r.totalCount ?? 0),
        first_time: isoTime(r.firstTime),
        last_time: isoTime(r.lastTime),
      }));
      return ok(
        {
          data,
          meta: { environment: client.env.name, hosts: client.env.hosts, kind, index: index ?? "(role default indexes)", earliest, count: data.length },
          hint: "Next: splunk_get_field_summary to see which fields the data has.",
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_field_summary",
    "Discover fields, frequencies and example values.",
    {
      index: z.string().optional().describe("Defaults to environment or role indexes."),
      sourcetype: z.string().optional(),
      earliest: earliestParam("-1h"),
      sample_size: z.number().int().min(1).optional().describe("Default: 5000."),
      max_fields: z.number().int().min(1).optional(),
    },
    async (args, { client, limits }) => {
      if (args.index) assertIndexName(args.index);
      const sample = Math.min(args.sample_size ?? 5000, 50000);
      const maxFields = Math.min(args.max_fields ?? limits.fields, 200, config.maxRows);
      if (args.sourcetype) validateQuery(`sourcetype=${quote(args.sourcetype)}`, client.env, config.redactor);
      if (args.index) validateQuery(`index=${args.index}`, client.env, config.redactor);
      const scoped = applyScope("", client.env, { index: args.index, sourcetype: args.sourcetype });
      const query = `${scoped.query} | head ${sample} | fieldsummary maxvals=${limits.examples} | sort - count | head ${maxFields}`;
      const earliest = args.earliest ?? "-1h";
      const { rows } = await runSearch(client, config, query, {
        earliest,
        latest: "now",
        app: client.env.app,
        maxRows: maxFields,
        rawLimit: limits.raw,
      });
      const data = rows.map((r) => {
        let top: unknown = [];
        try {
          const parsed = JSON.parse(String(r.values ?? "[]")) as Array<{ value: unknown }>;
          top = parsed.slice(0, limits.examples).map((v) => v.value);
        } catch {
          top = [];
        }
        const count = Number(r.count ?? 0);
        const fieldName = String(r.field ?? "");
        if (config.redactor?.isKeyName(fieldName) && Array.isArray(top)) {
          const red = config.redactor;
          top = (top as unknown[]).map((v) => red.pseudonym(red.keysMentioned(fieldName)[0] ?? fieldName, String(v)));
        }
        return {
          field: r.field,
          count,
          distinct_count: Number(r.distinct_count ?? 0),
          is_numeric: Number(r.numeric_count ?? 0) > count / 2,
          top_values: top,
        };
      });
      return ok(
        {
          data,
          meta: { environment: client.env.name, hosts: client.env.hosts, earliest, count: data.length, effective_query: query },
          hint: data.length === 0 ? "No events in this slice. Widen the time range or check the sourcetype." : undefined,
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_server_info",
    "Check connectivity, version, roles, license and health.",
    {},
    async (_args, { client, limits }) => {
      const info = await client.get<Feed>("/services/server/info");
      const c = info.entry?.[0]?.content ?? {};
      let health: unknown = null;
      try {
        const h = await client.get<Feed>("/services/server/health/splunkd");
        health = h.entry?.[0]?.content?.health ?? null;
      } catch {
        health = "unavailable";
      }
      return ok(
        {
          data: {
            version: c.version ?? null,
            build: c.build ?? null,
            server_name: c.serverName ?? null,
            server_roles: c.server_roles ?? [],
            os_name: c.os_name ?? null,
            license_state: c.licenseState ?? null,
            kvstore_status: c.kvStoreStatus ?? null,
            health,
          },
          meta: { environment: client.env.name },
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_current_user",
    "Inspect user, roles and capabilities for permission issues.",
    {},
    async (_args, { client, limits }) => {
      const res = await client.get<Feed>("/services/authentication/current-context");
      const c = res.entry?.[0]?.content ?? {};
      return ok(
        {
          data: {
            username: c.username ?? null,
            realname: c.realname ?? null,
            roles: c.roles ?? [],
            default_app: c.defaultApp ?? null,
            capabilities: c.capabilities ?? [],
          },
          meta: { environment: client.env.name },
        },
        limits.chars,
      );
    },
  );

  // ---------------------------------------------------------------- 3.3 reports and alerts
  const isAlert = (c: Record<string, unknown>) =>
    (c.alert_type !== undefined && c.alert_type !== "always") || truthy(c["alert.track"]) || String(c.actions ?? "") !== "";

  tool(
    "splunk_list_saved_searches",
    "Find reports and alerts by name, schedule or type.",
    {
      filter: z.string().optional().describe("Substring of the name."),
      app: anyAppParam,
      only_alerts: z.boolean().optional().describe("Require alert conditions or actions."),
      only_scheduled: z.boolean().optional(),
      max_rows: maxRows,
      offset,
    },
    async (args, { client, limits }) => {
      const res = await client.get<Feed>(`/servicesNS/-/${enc(args.app ?? "-")}/saved/searches`, {
        count: 0,
        search: sanitizeFilter(args.filter),
      });
      const all = (res.entry ?? [])
        .filter((e) => contains(e.name, args.filter))
        .map((e) => {
          const c = e.content ?? {};
          return {
            name: e.name,
            app: e.acl?.app ?? null,
            owner: e.acl?.owner ?? null,
            is_scheduled: truthy(c.is_scheduled),
            cron_schedule: c.cron_schedule ?? null,
            is_alert: isAlert(c),
            disabled: truthy(c.disabled),
            next_scheduled_time: c.next_scheduled_time ?? null,
          };
        })
        .filter((r) => !args.only_alerts || r.is_alert)
        .filter((r) => !args.only_scheduled || r.is_scheduled);
      const off = args.offset ?? 0;
      const limit = clampRows(args.max_rows, limits.rows, config);
      const page = all.slice(off, off + limit);
      const more = off + page.length < all.length;
      return ok(
        {
          data: page,
          meta: {
            environment: client.env.name,
            count: page.length,
            total: all.length,
            offset: off,
            truncated: more,
            ...(more ? { next_offset: off + page.length } : {}),
          },
          hint: more ? `More entries available. Call again with offset=${off + page.length} or use filter.` : undefined,
        },
        limits.chars,
      );
    },
  );

  async function loadSavedSearch(client: SplunkClient, name: string, app?: string): Promise<Entry> {
    const res = await client.get<Feed>(`/servicesNS/-/${enc(app ?? "-")}/saved/searches/${enc(name)}`);
    const entry = res.entry?.[0];
    if (!entry) {
      throw new SplunkMcpError("NOT_FOUND", `Saved search "${name}" not found.`, {
        hint: "Call splunk_list_saved_searches to get the exact name.",
      });
    }
    return entry;
  }

  tool(
    "splunk_get_saved_search",
    "Inspect saved SPL, schedule and alert settings.",
    { name: z.string(), app: anyAppParam },
    async (args, { client, limits }) => {
      const e = await loadSavedSearch(client, args.name, args.app);
      const c = e.content ?? {};
      return ok(
        {
          data: {
            name: e.name,
            app: e.acl?.app ?? null,
            owner: e.acl?.owner ?? null,
            description: c.description ?? "",
            search: c.search ?? "",
            earliest: c["dispatch.earliest_time"] ?? null,
            latest: c["dispatch.latest_time"] ?? null,
            is_scheduled: truthy(c.is_scheduled),
            cron_schedule: c.cron_schedule ?? null,
            disabled: truthy(c.disabled),
            is_alert: isAlert(c),
            alert_type: c.alert_type ?? null,
            alert_comparator: c.alert_comparator ?? null,
            alert_threshold: c.alert_threshold ?? null,
            alert_severity: c["alert.severity"] ?? null,
            actions: c.actions ?? "",
          },
          meta: { environment: client.env.name },
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_run_saved_search",
    "Run scoped saved event SPL without triggering alert actions.",
    {
      name: z.string(),
      app: anyAppParam,
      earliest: z.string().optional().describe("Overrides the saved start of the time range."),
      latest: z.string().optional().describe("Overrides the saved end of the time range."),
      max_rows: maxRows,
    },
    async (args, { client, limits }) => {
      const e = await loadSavedSearch(client, args.name, args.app);
      const spl = String(e.content?.search ?? "");
      // The stored SPL is never dispatched as is: it goes through the same checks
      // and gets the same mandatory host filter as a query written by the model.
      validateQuery(spl, client.env, config.redactor);
      const scoped = applyScope(spl, client.env);
      const earliest = args.earliest ?? String(e.content?.["dispatch.earliest_time"] || config.defaultEarliest);
      const latest = args.latest ?? String(e.content?.["dispatch.latest_time"] || "now");
      const limit = clampRows(args.max_rows, limits.rows, config);
      const { sid, status, rows, fetched, positions, blocked } = await runSearch(client, config, scoped.query, {
        earliest,
        latest,
        app: e.acl?.app ?? client.env.app,
        maxRows: limit,
        rawLimit: limits.raw,
      });
      const truncated = status.result_count > fetched;
      return ok(
        {
          data: rows,
          positions,
          meta: {
            environment: client.env.name,
            sid,
            count: rows.length,
            total: status.result_count,
            offset: 0,
            ...(truncated && fetched > 0 ? { next_offset: fetched } : {}),
            truncated,
            run_duration_s: status.run_duration_s,
            earliest,
            latest,
            effective_query: scoped.query,
            hosts: client.env.hosts,
            ...(blocked > 0 ? { blocked_rows: blocked } : {}),
          },
          hint:
            [
              truncated && fetched > 0
                ? "Use splunk_get_job_results with meta.sid and meta.next_offset."
                : undefined,
              blockedNote(blocked),
            ]
              .filter(Boolean)
              .join(" ") || undefined,
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_list_fired_alerts",
    "List trigger counts or, with name, individual alert triggers.",
    {
      name: z.string().optional(),
      max_rows: maxRows,
    },
    async (args, { client, limits }) => {
      const limit = clampRows(args.max_rows, limits.rows, config);
      if (!args.name) {
        const res = await client.get<Feed>("/servicesNS/-/-/alerts/fired_alerts", { count: limit });
        const data = (res.entry ?? [])
          .filter((e) => e.name !== "-")
          .map((e) => ({ alert_name: e.name, triggered_count: Number(e.content?.triggered_alert_count ?? 0), app: e.acl?.app ?? null }));
        return ok(
          {
            data,
            meta: { environment: client.env.name, count: data.length },
            hint: data.length > 0 ? "Call again with name to see when and why an alert triggered." : "No alerts have triggered.",
          },
          limits.chars,
        );
      }
      const res = await client.get<Feed>(`/servicesNS/-/-/alerts/fired_alerts/${enc(args.name)}`, { count: limit });
      const data = (res.entry ?? []).map((e) => ({
        alert_name: e.content?.savedsearch_name ?? args.name,
        trigger_time: isoTime(e.content?.trigger_time),
        severity: e.content?.severity ?? null,
        triggered_count: Number(e.content?.triggered_alerts ?? 0),
        app: e.acl?.app ?? null,
      }));
      return ok({ data, meta: { environment: client.env.name, count: data.length } }, limits.chars);
    },
  );

  // ---------------------------------------------------------------- 3.4 knowledge objects
  const KO_PATHS = {
    macros: "configs/conf-macros",
    lookups: "data/transforms/lookups",
    datamodels: "datamodel/model",
    dashboards: "data/ui/views",
  } as const;

  function koSummary(type: string, c: Record<string, unknown>): string {
    switch (type) {
      case "macros":
        return c.args ? `args: ${String(c.args)}` : "no args";
      case "lookups":
        return String(c.filename ?? c.collection ?? c.external_cmd ?? c.type ?? "");
      case "datamodels":
        return String(c.displayName ?? "");
      case "dashboards":
        return String(c.label ?? "");
      case "apps":
        return `${String(c.label ?? "")} v${String(c.version ?? "?")}${truthy(c.disabled) ? " (disabled)" : ""}`;
      default:
        return "";
    }
  }

  tool(
    "splunk_list_knowledge_objects",
    "Find knowledge objects or installed apps.",
    {
      type: z.enum(["macros", "lookups", "datamodels", "dashboards", "apps"]),
      filter: z.string().optional().describe("Substring of the name."),
      app: anyAppParam,
      max_rows: maxRows,
      offset,
    },
    async (args, { client, limits }) => {
      const path =
        args.type === "apps" ? "/services/apps/local" : `/servicesNS/-/${enc(args.app ?? "-")}/${KO_PATHS[args.type]}`;
      const off = args.offset ?? 0;
      const limit = clampRows(args.max_rows, limits.rows, config);
      const res = await client.get<Feed>(path, { count: limit, offset: off, search: sanitizeFilter(args.filter) });
      const entries = res.entry ?? [];
      const positions: number[] = [];
      const data = entries
        .filter((e, i) => {
          if (!contains(e.name, args.filter)) return false;
          positions.push(i);
          return true;
        })
        .map((e) => ({
          name: e.name,
          app: e.acl?.app ?? null,
          owner: e.acl?.owner ?? null,
          sharing: e.acl?.sharing ?? null,
          summary: koSummary(args.type, e.content ?? {}),
        }));
      const total = res.paging?.total ?? off + entries.length;
      const more = entries.length > 0 && off + entries.length < total;
      return ok(
        {
          data,
          positions,
          meta: {
            environment: client.env.name,
            type: args.type,
            count: data.length,
            total,
            offset: off,
            truncated: more,
            ...(more ? { next_offset: off + entries.length } : {}),
          },
          hint: more ? `More entries available. Call again with offset=${off + entries.length} or use filter.` : undefined,
        },
        limits.chars,
      );
    },
  );

  tool(
    "splunk_get_knowledge_object",
    "Read one object definition, configuration only.",
    {
      type: z.enum(["macros", "lookups", "datamodels", "dashboards"]),
      name: z.string(),
      app: anyAppParam,
    },
    async (args, { client, limits }) => {
      const res = await client.get<Feed>(`/servicesNS/-/${enc(args.app ?? "-")}/${KO_PATHS[args.type]}/${enc(args.name)}`);
      const e = res.entry?.[0];
      if (!e) {
        throw new SplunkMcpError("NOT_FOUND", `${args.type} "${args.name}" not found.`, {
          hint: "Call splunk_list_knowledge_objects to get the exact name.",
        });
      }
      const c = e.content ?? {};
      let definition: Record<string, unknown>;
      switch (args.type) {
        case "macros":
          definition = { definition: c.definition ?? "", args: c.args ?? "", iseval: truthy(c.iseval), description: c.description ?? "" };
          break;
        case "lookups":
          definition = {
            type: c.type ?? null,
            filename: c.filename ?? null,
            collection: c.collection ?? null,
            fields_list: c.fields_list ?? null,
            match_type: c.match_type ?? null,
            external_cmd: c.external_cmd ?? null,
          };
          break;
        case "datamodels": {
          let objects: unknown = [];
          try {
            const model = JSON.parse(String(c.description ?? "{}")) as {
              objects?: Array<{ objectName?: string; parentName?: string; fields?: Array<{ fieldName?: string }>; constraints?: Array<{ search?: string }> }>;
            };
            objects = (model.objects ?? []).map((o) => ({
              name: o.objectName,
              parent: o.parentName,
              constraints: (o.constraints ?? []).map((x) => x.search),
              fields: (o.fields ?? []).map((f) => f.fieldName),
            }));
          } catch {
            objects = [];
          }
          definition = { display_name: c.displayName ?? null, acceleration: c.acceleration ?? null, objects };
          break;
        }
        case "dashboards":
          definition = { label: c.label ?? null, source: String(c["eai:data"] ?? "") };
          break;
      }
      return ok(
        {
          data: { name: e.name, app: e.acl?.app ?? null, owner: e.acl?.owner ?? null, ...definition },
          meta: { environment: client.env.name, type: args.type },
        },
        limits.chars,
      );
    },
  );

  // ---------------------------------------------------------------- 3.5 KV store
  if (config.enableKvstore)
  tool(
    "splunk_query_kvstore",
    "Read KV records. Omit collection to list collections.",
    {
      app: appParam,
      collection: z.string().optional(),
      query: z.string().optional().describe('MongoDB-style filter as JSON string, e.g. {"status":"open"}.'),
      fields: z.array(z.string()).optional(),
      sort: z.string().optional().describe("Sort order, e.g. _key:1 (ascending) or updated:-1 (descending)."),
      max_rows: maxRows,
      offset,
    },
    async (args, { client, limits }) => {
      const app = args.app ?? client.env.app;
      if (!args.collection) {
        const res = await client.get<Feed>(`/servicesNS/nobody/${enc(app)}/storage/collections/config`, { count: 0 });
        const data = (res.entry ?? []).map((e) => ({ name: e.name, app: e.acl?.app ?? null }));
        return ok({ data, meta: { environment: client.env.name, app, count: data.length } }, limits.chars);
      }
      if (args.query) {
        try {
          JSON.parse(args.query);
        } catch {
          throw new SplunkMcpError("INVALID_ARGUMENT", "query must be valid JSON.", { hint: 'Example: {"status":"open"}' });
        }
      }
      const off = args.offset ?? 0;
      const limit = clampRows(args.max_rows, limits.rows, config);
      const rows = await client.get<Row[]>(
        `/servicesNS/nobody/${enc(app)}/storage/collections/data/${enc(args.collection)}`,
        { query: args.query, fields: args.fields?.join(","), sort: args.sort, limit, skip: off },
        true,
      );
      const all = Array.isArray(rows) ? rows : [];
      const { rows: data, blocked, positions } = dropBlockedRows(all, client.env.blockedHosts);
      const maybeMore = all.length === limit;
      return ok(
        {
          data,
          positions,
          meta: {
            environment: client.env.name,
            app,
            collection: args.collection,
            count: data.length,
            offset: off,
            truncated: maybeMore,
            ...(maybeMore ? { next_offset: off + all.length } : {}),
            ...(blocked > 0 ? { blocked_rows: blocked } : {}),
          },
          hint:
            [maybeMore ? `There may be more records. Call again with offset=${off + all.length}.` : undefined, blockedNote(blocked)]
              .filter(Boolean)
              .join(" ") || undefined,
        },
        limits.chars,
      );
    },
  );

}

export function serverInstructions(config: Config): string {
  const { eco, full } = profiles;
  return `Read-only Splunk. Use the user's environment. If missing, call splunk_list_environments and ask. Never guess or switch.
Scope and host filters are automatic. Never bypass BLOCKED_HOST or QUERY_NOT_ALLOWED. Stop and report AUTH_FAILED or LOGIN_BLOCKED without retrying.
Use event terms then pipes. No host filters, leading pipe, subsearches, macros, append/join/lookup/tstats/inputlookup. Check meta.effective_query. Discover sourcetypes and fields if needed.
Pseudonyms like [lastName#3fa9c2d1] are stable. Filter or group only. Never recover, copy, rename or extract protected values.
Set a time range (latest defaults to now), aggregate in SPL and select fields.
Optional mode per call (default ${config.defaultMode}): eco/full defaults to ${eco.rows}/${full.rows} rows (max ${config.maxRows}), ${eco.raw}/${full.raw} _raw chars, ${eco.fields}/${full.fields} summary fields. Start with the configured default. Use full for needed detail.
Reuse sid in the same session and environment. For detail use splunk_get_job_results with mode=full, original offset and small max_rows. If truncated, page only via meta.next_offset or narrow the request. Never repeat an unchanged page.`;
}
