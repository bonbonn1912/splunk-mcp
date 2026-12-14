import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig } from "../dist/config.js";
import { SplunkMcpError } from "../dist/errors.js";
import { translateEnvironmentsFile } from "../dist/files.js";
import { fail, ok } from "../dist/format.js";
import { Redactor } from "../dist/redact.js";
import { createServer } from "../dist/server.js";

const env = {
  SPLUNK_URL: "https://splunk.invalid:8089",
  SPLUNK_TOKEN: "test-only",
  SPLUNK_HOST_TEST: "testhost",
  SPLUNK_BLOCKED_HOSTS: "blockedhost",
  SPLUNK_EXCLUDE_ACTUATOR: "true",
};
const text = (result) => result.content[0].text;
const parse = (result) => JSON.parse(text(result));

async function setup(t, rows, options = {}) {
  const config = { ...loadConfig(env), ...options };
  const { server, pool } = createServer(config);
  const jobs = [];
  const pages = [];
  const splunk = {
    env: config.environments.get("TEST"),
    username: async () => "tester",
    post: async (_path, form) => {
      jobs.push(form.search);
      return { sid: `test-job-${jobs.length}` };
    },
    get: async (path, params) => {
      if (path.endsWith("/results")) {
        pages.push(params);
        return { results: rows.slice(params.offset, params.offset + params.count) };
      }
      if (path.includes("/saved/searches/")) return { entry: [{ content: { search: "error" } }] };
      if (path.includes("/storage/collections/data/")) return rows.slice(params.skip, params.skip + params.limit);
      return { entry: [{ content: { isDone: true, resultCount: rows.length, scanCount: 123, runDuration: 0.1 } }] };
    },
  };
  pool.get = () => splunk;
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  await server.connect(a);
  await client.connect(b);
  t.after(async () => {
    await client.close();
    await server.close();
    pool.closeAll();
  });
  const call = async (name, args) => {
    const result = await client.callTool({ name: "splunk_" + name, arguments: { environment: "TEST", ...args } });
    assert.ok(!result.isError, text(result));
    return parse(result);
  };
  return { client, jobs, pages, call };
}

test("configuration accepts only eco and full, with eco as the default", () => {
  assert.equal(loadConfig(env).defaultMode, "eco");
  const file = translateEnvironmentsFile({ defaultMode: "full" }, "example");
  assert.equal(file.SPLUNK_DEFAULT_MODE, "full");
  assert.equal(loadConfig({ ...env, ...file }).defaultMode, "full");
  assert.throws(() => loadConfig({ ...env, SPLUNK_DEFAULT_MODE: "other" }), { code: "CONFIG_ERROR" });
  assert.throws(() => loadConfig({ ...env, SPLUNK_MAX_OUTPUT_CHARS: "1" }), { code: "CONFIG_ERROR" });
});

test("one optional mode enum on every tool, including environments and optional KV", async (t) => {
  const { client, jobs } = await setup(t, [], { enableKvstore: true, defaultMode: "full" });
  const { tools } = await client.listTools();
  assert.equal(tools.length, 19);
  for (const { inputSchema } of tools) {
    assert.deepEqual(inputSchema.properties.mode.enum, ["eco", "full"]);
    assert.ok(!inputSchema.required?.includes("mode"));
  }
  assert.match(client.getInstructions(), /default full/);
  const result = await client.callTool({ name: "splunk_list_environments", arguments: {} });
  assert.equal(parse(result).data[0].name, "TEST");
  const invalid = await client.callTool({ name: "splunk_search", arguments: { environment: "TEST", query: "*", mode: "invalid" } });
  assert.equal(invalid.isError, true);
  assert.equal(jobs.length, 0);
});

test("concurrent modes keep independent limits and the same search metadata", async (t) => {
  const rows = Array.from({ length: 120 }, (_, id) => ({ id }));
  const { call } = await setup(t, rows);
  const [eco, full] = await Promise.all([call("search", { query: "*" }), call("search", { query: "*", mode: "full" })]);
  assert.equal(eco.data.length, 10);
  assert.equal(full.data.length, 100);
  for (const r of [eco, full]) {
    assert.equal(r.meta.next_offset, r.data.length);
    assert.equal(r.meta.total, 120);
    assert.equal(r.meta.scan_count, 123);
    assert.equal(r.meta.run_duration_s, 0.1);
    assert.equal(r.meta.earliest, "-24h");
    assert.equal(r.meta.latest, "now");
    assert.deepEqual(r.meta.hosts, ["testhost"]);
    assert.deepEqual(r.meta.excluded, ['NOT "/actuator"']);
    assert.equal(new URL(r.meta.web_url).searchParams.get("q"), r.meta.effective_query);
  }
  assert.equal((await call("search", { query: "*", max_rows: 13 })).data.length, 13);
});

test("full can revisit one eco event without running another search or changing defaults", async (t) => {
  const raw = "a".repeat(2400);
  const { call, jobs, pages } = await setup(t, [{ id: 1, _raw: raw }, { id: 2, _raw: raw }]);
  const first = await call("search", { query: "*" });
  assert.equal(first.data[0]._raw, "a".repeat(300) + "… [2100 more chars]");
  const sid = first.meta.sid;
  const detail = await call("get_job_results", { sid, offset: 1, max_rows: 1, mode: "full", fields: ["_raw"] });
  assert.deepEqual(detail.data, [{ _raw: "a".repeat(2000) + "… [400 more chars]" }]);
  const back = await call("get_job_results", { sid });
  assert.deepEqual(back.data, first.data);
  assert.equal(jobs.length, 1);
  assert.deepEqual(pages[1], { offset: 1, count: 1 });
});

test("global full default, explicit eco, saved SPL and global caps", async (t) => {
  const rows = Array.from({ length: 20 }, () => ({ _raw: "x".repeat(500) }));
  const { call, pages } = await setup(t, rows, { defaultMode: "full", maxRows: 12, maxOutputChars: 1600 });
  for (const mode of [undefined, "eco"]) {
    const page = await call("run_saved_search", { name: "report", mode });
    assert.equal(pages.at(-1).count, mode === "eco" ? 10 : 12);
    assert.ok(JSON.stringify(page).length <= 1600);
    assert.ok(page.meta.truncated);
    assert.equal(page.meta.next_offset, page.data.length);
    assert.equal(page.data[0]._raw.startsWith("x".repeat(500)), !mode);
  }
});

test("field summaries request and return the profile's fields and example counts", async (t) => {
  const values = JSON.stringify(Array.from({ length: 6 }, (_, value) => ({ value })));
  const { call, jobs } = await setup(t, Array.from({ length: 60 }, (_, i) => ({ field: "f" + i, values })));
  for (const [mode, count, examples] of [["eco", 15, 2], ["full", 50, 5]]) {
    const result = await call("get_field_summary", { mode });
    assert.equal(result.data.length, count);
    assert.equal(result.data[0].top_values.length, examples);
    assert.ok(jobs.at(-1).endsWith(`fieldsummary maxvals=${examples} | sort - count | head ${count}`));
  }
  assert.equal((await call("get_field_summary", { max_fields: 3 })).data.length, 3);
});

test("paging over blocked rows advances to the first omitted source row for search and KV", async (t) => {
  const rows = [{ host: "blockedhost" }, { id: 1, msg: "x".repeat(4600) }, { host: "blockedhost" }, { id: 2, msg: "y".repeat(4600) }];
  const { call } = await setup(t, rows, { enableKvstore: true });
  for (const [name, args] of [["search", { query: "*" }], ["query_kvstore", { collection: "demo" }]]) {
    const first = await call(name, args);
    assert.equal(first.data.length, 1);
    assert.equal(first.data[0].id, 1);
    assert.equal(first.meta.next_offset, 3);
    assert.equal(first.meta.blocked_rows, 2);
    assert.equal(first.meta.dropped_for_size, 1);
    assert.ok(JSON.stringify(first).length <= 8000);
    const next = name === "search"
      ? await call("get_job_results", { offset: first.meta.next_offset, sid: first.meta.sid })
      : await call(name, { ...args, offset: first.meta.next_offset });
    assert.deepEqual(next.data.map((r) => r.id), [2]);
    assert.equal(next.meta.next_offset, undefined);
  }
});

test("an oversized first row never points back to itself and can be retrieved in full", async (t) => {
  const { call, jobs } = await setup(t, [{ msg: "x".repeat(12000) }, { msg: "ok" }]);
  const first = await call("search", { query: "*", max_rows: 1 });
  assert.equal(first.meta.count, 0);
  assert.equal(first.meta.truncated, true);
  assert.equal(first.meta.next_offset, undefined);
  assert.match(first.hint, /fewer fields/);
  const full = await call("get_job_results", { sid: first.meta.sid, mode: "full", max_rows: 1 });
  assert.equal(full.data[0].msg.length, 12000);
  assert.equal(full.meta.next_offset, 1);
  assert.equal(jobs.length, 1);
});

test("both profiles redact full events before trimming and omit only the unsafe metadata link", async (t) => {
  const row = { _raw: JSON.stringify({ padding: "x".repeat(250), lastName: "Mustermann".repeat(250) }) };
  const { call } = await setup(t, [row], { redactor: new Redactor({ keys: ["lastName"] }) });
  for (const mode of ["eco", "full"]) {
    const result = await call("search", { query: "*", mode });
    assert.doesNotMatch(JSON.stringify(result), /Mustermann/);
    assert.match(result.data[0]._raw, /lastName#/);
    assert.ok(result.meta.effective_query);
    assert.ok(!("web_url" in result.meta));
  }
});

test("escaped strings, nested lists, metadata overflow and error content respect the JSON budget", () => {
  const large = '"\\\n'.repeat(25000);
  for (const limit of [128, 8000, 40000]) {
    const object = ok({ data: { name: "test", objects: [{ fields: [large] }], source: large } }, limit);
    assert.ok(text(object).length <= limit);
    if (limit > 128) {
      assert.equal(parse(object).meta.truncated, true);
      assert.equal(parse(object).data.name, "test");
    }
    const meta = ok({ data: { sid: "job" }, controlDataKeys: ["sid"], meta: { effective_query: large } }, limit);
    assert.equal(meta.isError, true);
    assert.equal(parse(meta).error.code, "OUTPUT_TOO_LARGE");
    if (limit > 128) assert.equal(parse(meta).meta.sid, "job");
    assert.ok(text(meta).length <= limit);
    const error = fail(new SplunkMcpError("JOB_FAILED", large, { splunkMessages: [large], meta: { sid: "job" } }), limit);
    assert.ok(text(error).length <= limit);
    assert.equal(error.isError, true);
    assert.equal(parse(error).error.code, "JOB_FAILED");
    assert.equal(parse(error).meta.sid, "job");
  }
});
