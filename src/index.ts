#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { registerSecurityTools } from "./tools/security.js";
import { registerQualityTools } from "./tools/quality.js";
import { registerComplianceTools } from "./tools/compliance.js";
import { registerRemediationTools } from "./tools/remediation.js";
import { registerPatternTools } from "./tools/patterns.js";
import { registerSBOMTools } from "./tools/sbom.js";
import { registerContainerTools } from "./tools/containers.js";
import { registerIaCTools } from "./tools/iac.js";
import { registerGitHubTools } from "./tools/github.js";
import { registerReportTools } from "./tools/report.js";

// Create server instance
const server = new McpServer({
  name: "codeguardian",
  version: "1.0.0",
});

// Register tools
registerSecurityTools(server);
registerQualityTools(server);
registerComplianceTools(server);
registerRemediationTools(server);
registerPatternTools(server);
registerSBOMTools(server);
registerContainerTools(server);
registerIaCTools(server);
registerGitHubTools(server);
registerReportTools(server);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("CodeGuardian MCP Server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error in main():", error);
  process.exit(1);
});
