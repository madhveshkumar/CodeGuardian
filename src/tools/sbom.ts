import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "fs";
import * as path from "path";
import { runCommand } from "../utils/shell.js";

interface SBOMComponent {
  name: string;
  version: string;
  type: "library" | "framework" | "application" | "container" | "os";
  purl?: string; // Package URL
  licenses?: string[];
  supplier?: string;
  description?: string;
}

interface SBOM {
  bomFormat: "CycloneDX" | "SPDX";
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ name: string; version: string }>;
    component?: {
      name: string;
      version: string;
      type: string;
    };
  };
  components: SBOMComponent[];
}

export function registerSBOMTools(server: McpServer) {
  // Generate SBOM from project
  server.tool(
    "generate_sbom",
    {
      projectPath: z.string().describe("Path to the project root"),
      format: z.enum(["cyclonedx", "spdx"]).optional().describe("SBOM format (default: cyclonedx)"),
      includeDevDeps: z.boolean().optional().describe("Include dev dependencies (default: false)")
    },
    async ({ projectPath, format = "cyclonedx", includeDevDeps = false }) => {
      if (!fs.existsSync(projectPath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Path not found: ${projectPath}` }, null, 2)
          }]
        };
      }

      const components: SBOMComponent[] = [];
      const detectedManifests: string[] = [];

      // Detect and parse package.json (Node.js)
      const packageJsonPath = path.join(projectPath, "package.json");
      if (fs.existsSync(packageJsonPath)) {
        detectedManifests.push("package.json");
        const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, "utf-8"));
        
        // Parse dependencies
        const deps = packageJson.dependencies || {};
        for (const [name, version] of Object.entries(deps)) {
          components.push({
            name,
            version: String(version).replace(/^[\^~]/, ""),
            type: "library",
            purl: `pkg:npm/${name}@${String(version).replace(/^[\^~]/, "")}`
          });
        }

        // Parse dev dependencies if requested
        if (includeDevDeps) {
          const devDeps = packageJson.devDependencies || {};
          for (const [name, version] of Object.entries(devDeps)) {
            components.push({
              name,
              version: String(version).replace(/^[\^~]/, ""),
              type: "library",
              purl: `pkg:npm/${name}@${String(version).replace(/^[\^~]/, "")}`
            });
          }
        }
      }

      // Detect and parse requirements.txt (Python)
      const requirementsPath = path.join(projectPath, "requirements.txt");
      if (fs.existsSync(requirementsPath)) {
        detectedManifests.push("requirements.txt");
        const content = fs.readFileSync(requirementsPath, "utf-8");
        const lines = content.split("\n").filter(l => l.trim() && !l.startsWith("#"));
        
        for (const line of lines) {
          const match = line.match(/^([a-zA-Z0-9_-]+)([=<>!]+)?(.+)?$/);
          if (match) {
            const [, name, , version] = match;
            components.push({
              name,
              version: version || "unknown",
              type: "library",
              purl: `pkg:pypi/${name}@${version || "unknown"}`
            });
          }
        }
      }

      // Detect and parse pyproject.toml (Python)
      const pyprojectPath = path.join(projectPath, "pyproject.toml");
      if (fs.existsSync(pyprojectPath)) {
        detectedManifests.push("pyproject.toml");
        const content = fs.readFileSync(pyprojectPath, "utf-8");
        
        // Simple TOML parsing for dependencies
        const depsMatch = content.match(/\[project\.dependencies\]([\s\S]*?)(?=\[|$)/);
        if (depsMatch) {
          const depsSection = depsMatch[1];
          const depLines = depsSection.match(/"([^"]+)"/g) || [];
          
          for (const dep of depLines) {
            const depStr = dep.replace(/"/g, "");
            const match = depStr.match(/^([a-zA-Z0-9_-]+)([=<>!]+)?(.+)?$/);
            if (match) {
              const [, name, , version] = match;
              components.push({
                name,
                version: version || "unknown",
                type: "library",
                purl: `pkg:pypi/${name}@${version || "unknown"}`
              });
            }
          }
        }
      }

      // Detect and parse go.mod (Go)
      const goModPath = path.join(projectPath, "go.mod");
      if (fs.existsSync(goModPath)) {
        detectedManifests.push("go.mod");
        const content = fs.readFileSync(goModPath, "utf-8");
        const requireBlock = content.match(/require\s*\(([\s\S]*?)\)/);
        
        if (requireBlock) {
          const lines = requireBlock[1].split("\n").filter(l => l.trim());
          for (const line of lines) {
            const match = line.trim().match(/^([^\s]+)\s+v?(.+)$/);
            if (match) {
              const [, name, version] = match;
              components.push({
                name,
                version,
                type: "library",
                purl: `pkg:golang/${name}@${version}`
              });
            }
          }
        }
      }

      // Detect and parse Cargo.toml (Rust)
      const cargoPath = path.join(projectPath, "Cargo.toml");
      if (fs.existsSync(cargoPath)) {
        detectedManifests.push("Cargo.toml");
        const content = fs.readFileSync(cargoPath, "utf-8");
        
        // Parse [dependencies] section
        const depsMatch = content.match(/\[dependencies\]([\s\S]*?)(?=\[|$)/);
        if (depsMatch) {
          const depsSection = depsMatch[1];
          const lines = depsSection.split("\n").filter(l => l.trim() && !l.startsWith("#"));
          
          for (const line of lines) {
            // Handle: package = "version" or package = { version = "x" }
            const simpleMatch = line.match(/^([a-zA-Z0-9_-]+)\s*=\s*"([^"]+)"/);
            const complexMatch = line.match(/^([a-zA-Z0-9_-]+)\s*=\s*\{.*version\s*=\s*"([^"]+)"/);
            
            const match = simpleMatch || complexMatch;
            if (match) {
              const [, name, version] = match;
              components.push({
                name,
                version,
                type: "library",
                purl: `pkg:cargo/${name}@${version}`
              });
            }
          }
        }
      }

      // Detect and parse pom.xml (Java/Maven)
      const pomPath = path.join(projectPath, "pom.xml");
      if (fs.existsSync(pomPath)) {
        detectedManifests.push("pom.xml");
        const content = fs.readFileSync(pomPath, "utf-8");
        
        // Simple XML parsing for dependencies
        const depRegex = /<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<]+)<\/version>[\s\S]*?<\/dependency>/g;
        let match;
        
        while ((match = depRegex.exec(content)) !== null) {
          const [, groupId, artifactId, version] = match;
          components.push({
            name: `${groupId}:${artifactId}`,
            version,
            type: "library",
            purl: `pkg:maven/${groupId}/${artifactId}@${version}`
          });
        }
      }

      // Detect and parse build.gradle (Java/Gradle)
      const gradlePath = path.join(projectPath, "build.gradle");
      if (fs.existsSync(gradlePath)) {
        detectedManifests.push("build.gradle");
        const content = fs.readFileSync(gradlePath, "utf-8");
        
        // Parse implementation/compile dependencies
        const depRegex = /(?:implementation|compile|api)\s+['"]([^:]+):([^:]+):([^'"]+)['"]/g;
        let match;
        
        while ((match = depRegex.exec(content)) !== null) {
          const [, groupId, artifactId, version] = match;
          components.push({
            name: `${groupId}:${artifactId}`,
            version,
            type: "library",
            purl: `pkg:maven/${groupId}/${artifactId}@${version}`
          });
        }
      }

      // Build SBOM document
      const sbom: SBOM = {
        bomFormat: format === "cyclonedx" ? "CycloneDX" : "SPDX",
        specVersion: format === "cyclonedx" ? "1.5" : "2.3",
        serialNumber: `urn:uuid:${generateUUID()}`,
        version: 1,
        metadata: {
          timestamp: new Date().toISOString(),
          tools: [{ name: "codeguardian-mcp", version: "1.0.0" }],
          component: {
            name: path.basename(projectPath),
            version: "1.0.0",
            type: "application"
          }
        },
        components
      };

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: true,
            format: sbom.bomFormat,
            detectedManifests,
            componentCount: components.length,
            sbom
          }, null, 2)
        }]
      };
    }
  );

  // Analyze SBOM for vulnerabilities
  server.tool(
    "analyze_sbom",
    {
      projectPath: z.string().describe("Path to the project root"),
      sbomJson: z.string().optional().describe("SBOM JSON string (if not provided, will generate from project)")
    },
    async ({ projectPath, sbomJson }) => {
      let sbom: SBOM;

      if (sbomJson) {
        try {
          sbom = JSON.parse(sbomJson);
        } catch {
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({ error: "Invalid SBOM JSON" }, null, 2)
            }]
          };
        }
      } else {
        // Generate SBOM first (simplified - in real implementation would call generate_sbom)
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              error: "Please provide sbomJson or use generate_sbom first"
            }, null, 2)
          }]
        };
      }

      // Analyze components for known issues
      const analysis = {
        totalComponents: sbom.components.length,
        byType: {} as Record<string, number>,
        outdatedPackages: [] as Array<{ name: string; currentVersion: string; reason: string }>,
        licenseConcerns: [] as Array<{ name: string; license: string; concern: string }>,
        recommendations: [] as string[]
      };

      // Count by type
      for (const comp of sbom.components) {
        analysis.byType[comp.type] = (analysis.byType[comp.type] || 0) + 1;
      }

      // Check for potentially outdated or problematic packages
      const knownIssues: Record<string, string> = {
        "lodash": "Versions < 4.17.21 have prototype pollution vulnerabilities",
        "axios": "Versions < 1.0.0 may have security issues",
        "moment": "Consider migrating to date-fns or dayjs (moment is in maintenance mode)",
        "request": "Package is deprecated, use axios or node-fetch instead"
      };

      for (const comp of sbom.components) {
        const baseName = comp.name.split("/").pop() || comp.name;
        if (knownIssues[baseName]) {
          analysis.outdatedPackages.push({
            name: comp.name,
            currentVersion: comp.version,
            reason: knownIssues[baseName]
          });
        }
      }

      // License analysis (simplified)
      const copyleftLicenses = ["GPL", "AGPL", "LGPL", "MPL"];
      for (const comp of sbom.components) {
        if (comp.licenses) {
          for (const license of comp.licenses) {
            if (copyleftLicenses.some(l => license.toUpperCase().includes(l))) {
              analysis.licenseConcerns.push({
                name: comp.name,
                license,
                concern: "Copyleft license may have compliance requirements"
              });
            }
          }
        }
      }

      // Generate recommendations
      if (analysis.outdatedPackages.length > 0) {
        analysis.recommendations.push(`Review and update ${analysis.outdatedPackages.length} potentially problematic packages`);
      }
      if (analysis.licenseConcerns.length > 0) {
        analysis.recommendations.push(`Review ${analysis.licenseConcerns.length} packages with copyleft licenses for compliance`);
      }
      if (sbom.components.length > 100) {
        analysis.recommendations.push("Consider dependency audit to reduce attack surface");
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify(analysis, null, 2)
        }]
      };
    }
  );

  // Export SBOM to file
  server.tool(
    "export_sbom",
    {
      projectPath: z.string().describe("Path to the project root"),
      outputPath: z.string().describe("Path for output file"),
      format: z.enum(["cyclonedx", "spdx"]).optional().describe("SBOM format")
    },
    async ({ projectPath, outputPath, format = "cyclonedx" }) => {
      // Try to use syft if available for more comprehensive SBOM
      const syftResult = await runCommand(`syft ${projectPath} -o ${format}-json`);
      
      if (syftResult.exitCode === 0) {
        fs.writeFileSync(outputPath, syftResult.stdout);
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: true,
              message: `SBOM exported using syft to ${outputPath}`,
              tool: "syft",
              format
            }, null, 2)
          }]
        };
      }

      // Fallback: Generate our own SBOM
      // This would call generate_sbom internally in a real implementation
      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: false,
            error: "syft not found. Install with: brew install syft (macOS) or see https://github.com/anchore/syft",
            alternative: "Use generate_sbom tool to create SBOM manually"
          }, null, 2)
        }]
      };
    }
  );
}

function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}
