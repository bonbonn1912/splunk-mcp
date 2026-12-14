import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ClientPool } from "./client.js";
import type { Config } from "./config.js";
import { setRedactor } from "./format.js";
import { registerTools, serverInstructions } from "./tools.js";

export const VERSION = "0.1.0";

export function createServer(config: Config): { server: McpServer; pool: ClientPool } {
  setRedactor(config.redactor);
  const pool = new ClientPool(config);
  const server = new McpServer({ name: "splunk-mcp", version: VERSION }, { instructions: serverInstructions(config) });
  registerTools(server, config, pool);
  return { server, pool };
}
