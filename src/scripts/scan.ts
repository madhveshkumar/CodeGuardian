import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import path from "path";
import { fileURLToPath } from "url";

// Get valid project root - use process.cwd() as base for relative path resolution
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// When running from project root, build/index.js is relative to cwd
const projectRoot = process.cwd();

async function runScan() {
  const targetDir = process.argv[2];
  const language = process.argv[3];

  if (!targetDir || !language) {
    console.error("Usage: npm run scan -- <directory_to_scan> <language>");
    console.error("Languages: javascript, typescript, python, go, java, rust");
    process.exit(1);
  }

  const serverPath = path.join(projectRoot, "build", "index.js");

  console.log(`Connecting to MCP server at: ${serverPath}`);

  const transport = new StdioClientTransport({
    command: "node",
    args: [serverPath],
  });

  const client = new Client(
    {
      name: "manual-scanner",
      version: "1.0.0",
    },
    {
      capabilities: {},
    }
  );

  try {
    await client.connect(transport);

    console.log(`Scanning directory: ${targetDir}`);
    console.log(`Language: ${language}`);

    const result = await client.callTool({
      name: "security_vulnerability_scan",
      arguments: {
        directory: targetDir,
        language: language,
      },
    });

    console.log("\n--- Scan Results ---\n");
    // @ts-ignore
    result.content.forEach((item: any) => {
        if (item.type === 'text') {
            console.log(item.text);
        }
    });

  } catch (error) {
    console.error("Error running scan:", error);
  } finally {
    await client.close();
  }
}

runScan();
