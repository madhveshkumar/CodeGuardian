import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { executeCommand } from "../utils/shell.js";
import fs from "fs/promises";
import path from "path";

export function registerReportTools(server: McpServer) {
  // Generate Comprehensive Security Report
  server.tool(
    "generate_report",
    {
      directory: z.string().describe("Project directory to analyze"),
      reportType: z.enum(["security", "quality", "compliance", "full"]).describe("Type of report to generate"),
      format: z.enum(["json", "markdown", "html"]).optional().describe("Output format (default: json)"),
      outputFile: z.string().optional().describe("Optional file path to save the report"),
    },
    async ({ directory, reportType, format = "json", outputFile }) => {
      try {
        const report: {
          metadata: {
            generatedAt: string;
            projectDirectory: string;
            reportType: string;
            format: string;
          };
          summary: {
            totalIssues: number;
            critical: number;
            high: number;
            medium: number;
            low: number;
            info: number;
            score?: number;
          };
          sections: Array<{
            name: string;
            status: "pass" | "warn" | "fail";
            findings: Array<{
              severity: string;
              category: string;
              description: string;
              file?: string;
              line?: number;
              recommendation?: string;
            }>;
          }>;
          recommendations: string[];
        } = {
          metadata: {
            generatedAt: new Date().toISOString(),
            projectDirectory: directory,
            reportType,
            format,
          },
          summary: {
            totalIssues: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
          },
          sections: [],
          recommendations: [],
        };

        // Helper to count files
        async function countFiles(dir: string, extensions: string[]): Promise<number> {
          let count = 0;
          try {
            const entries = await fs.readdir(dir, { withFileTypes: true });
            for (const entry of entries) {
              const fullPath = path.join(dir, entry.name);
              if (entry.isDirectory() && !entry.name.startsWith(".") && 
                  !["node_modules", "vendor", "dist", "build"].includes(entry.name)) {
                count += await countFiles(fullPath, extensions);
              } else if (entry.isFile() && extensions.some(ext => entry.name.endsWith(ext))) {
                count++;
              }
            }
          } catch (e) {
            // Skip inaccessible directories
          }
          return count;
        }

        // Detect project type
        async function detectProjectType(): Promise<{ language: string; framework: string | null }> {
          try {
            // Check for package.json (Node.js)
            const pkgPath = path.join(directory, "package.json");
            try {
              const pkgContent = await fs.readFile(pkgPath, "utf-8");
              const pkg = JSON.parse(pkgContent);
              const deps = { ...pkg.dependencies, ...pkg.devDependencies };
              
              if (deps["react"]) return { language: "typescript/javascript", framework: "React" };
              if (deps["vue"]) return { language: "typescript/javascript", framework: "Vue" };
              if (deps["@angular/core"]) return { language: "typescript", framework: "Angular" };
              if (deps["express"]) return { language: "typescript/javascript", framework: "Express" };
              if (deps["next"]) return { language: "typescript/javascript", framework: "Next.js" };
              
              return { language: "typescript/javascript", framework: null };
            } catch (e) {}

            // Check for requirements.txt or setup.py (Python)
            try {
              await fs.access(path.join(directory, "requirements.txt"));
              return { language: "python", framework: null };
            } catch (e) {}
            try {
              await fs.access(path.join(directory, "setup.py"));
              return { language: "python", framework: null };
            } catch (e) {}

            // Check for pom.xml or build.gradle (Java)
            try {
              await fs.access(path.join(directory, "pom.xml"));
              return { language: "java", framework: "Maven" };
            } catch (e) {}
            try {
              await fs.access(path.join(directory, "build.gradle"));
              return { language: "java", framework: "Gradle" };
            } catch (e) {}

            // Check for go.mod (Go)
            try {
              await fs.access(path.join(directory, "go.mod"));
              return { language: "go", framework: null };
            } catch (e) {}

            return { language: "unknown", framework: null };
          } catch (e) {
            return { language: "unknown", framework: null };
          }
        }

        const projectInfo = await detectProjectType();

        // Security scan section
        if (reportType === "security" || reportType === "full") {
          const securityFindings: Array<{
            severity: string;
            category: string;
            description: string;
            file?: string;
            line?: number;
            recommendation?: string;
          }> = [];

          // Run basic security patterns scan
          const SECURITY_PATTERNS = [
            { pattern: /eval\s*\(/g, severity: "HIGH", category: "Code Injection", description: "eval() usage detected" },
            { pattern: /exec\s*\(/g, severity: "HIGH", category: "Command Injection", description: "exec() usage detected" },
            { pattern: /innerHTML\s*=/g, severity: "MEDIUM", category: "XSS", description: "innerHTML assignment" },
            { pattern: /password|secret|api_key|token/gi, severity: "MEDIUM", category: "Potential Secret", description: "Possible hardcoded credential" },
            { pattern: /http:\/\/(?!localhost)/g, severity: "LOW", category: "Insecure Protocol", description: "HTTP instead of HTTPS" },
            { pattern: /TODO|FIXME|HACK/g, severity: "INFO", category: "Code Quality", description: "Developer note found" },
          ];

          async function scanFileSecurity(file: string) {
            try {
              const content = await fs.readFile(file, "utf-8");
              const lines = content.split("\n");

              lines.forEach((line, idx) => {
                SECURITY_PATTERNS.forEach(({ pattern, severity, category, description }) => {
                  if (pattern.test(line)) {
                    securityFindings.push({
                      severity,
                      category,
                      description,
                      file: path.relative(directory, file),
                      line: idx + 1,
                    });
                  }
                  pattern.lastIndex = 0;
                });
              });
            } catch (e) {}
          }

          async function scanDirSecurity(dir: string) {
            try {
              const entries = await fs.readdir(dir, { withFileTypes: true });
              for (const entry of entries) {
                const fullPath = path.join(dir, entry.name);
                if (entry.isDirectory() && !entry.name.startsWith(".") &&
                    !["node_modules", "vendor", "dist", "build", "__pycache__"].includes(entry.name)) {
                  await scanDirSecurity(fullPath);
                } else if (entry.isFile() && /\.(js|ts|jsx|tsx|py|java|go|php|rb)$/.test(entry.name)) {
                  await scanFileSecurity(fullPath);
                }
              }
            } catch (e) {}
          }

          await scanDirSecurity(directory);

          const secStatus = securityFindings.filter(f => ["HIGH", "CRITICAL"].includes(f.severity)).length > 0 ? "fail" :
                           securityFindings.filter(f => f.severity === "MEDIUM").length > 0 ? "warn" : "pass";

          report.sections.push({
            name: "Security Vulnerabilities",
            status: secStatus,
            findings: securityFindings,
          });

          // Update summary
          securityFindings.forEach(f => {
            report.summary.totalIssues++;
            switch (f.severity) {
              case "CRITICAL": report.summary.critical++; break;
              case "HIGH": report.summary.high++; break;
              case "MEDIUM": report.summary.medium++; break;
              case "LOW": report.summary.low++; break;
              case "INFO": report.summary.info++; break;
            }
          });

          if (securityFindings.length > 0) {
            report.recommendations.push("Review and fix security vulnerabilities, prioritizing CRITICAL and HIGH severity");
          }
        }

        // Quality scan section
        if (reportType === "quality" || reportType === "full") {
          const qualityFindings: Array<{
            severity: string;
            category: string;
            description: string;
            file?: string;
            line?: number;
            recommendation?: string;
          }> = [];

          // Check for common quality issues
          const fileCount = await countFiles(directory, [".js", ".ts", ".jsx", ".tsx", ".py", ".java", ".go"]);

          // Check for tests
          const testCount = await countFiles(directory, [".test.js", ".test.ts", ".spec.js", ".spec.ts", "_test.go", "_test.py"]);

          if (testCount === 0) {
            qualityFindings.push({
              severity: "MEDIUM",
              category: "Testing",
              description: "No test files detected",
              recommendation: "Add unit tests to improve code reliability",
            });
          } else if (testCount < fileCount * 0.3) {
            qualityFindings.push({
              severity: "LOW",
              category: "Testing",
              description: `Low test coverage: ${testCount} test files for ${fileCount} source files`,
              recommendation: "Increase test coverage to at least 70%",
            });
          }

          // Check for linting config
          const lintConfigs = [".eslintrc", ".eslintrc.js", ".eslintrc.json", "eslint.config.js", ".pylintrc", "pyproject.toml"];
          let hasLintConfig = false;
          for (const config of lintConfigs) {
            try {
              await fs.access(path.join(directory, config));
              hasLintConfig = true;
              break;
            } catch (e) {}
          }

          if (!hasLintConfig) {
            qualityFindings.push({
              severity: "LOW",
              category: "Code Style",
              description: "No linting configuration found",
              recommendation: "Add ESLint, Pylint, or similar linter configuration",
            });
          }

          // Check for documentation
          let hasReadme = false;
          try {
            await fs.access(path.join(directory, "README.md"));
            hasReadme = true;
          } catch (e) {}

          if (!hasReadme) {
            qualityFindings.push({
              severity: "LOW",
              category: "Documentation",
              description: "No README.md found",
              recommendation: "Add a README.md with project documentation",
            });
          }

          const qualStatus = qualityFindings.filter(f => f.severity === "MEDIUM").length > 0 ? "warn" : "pass";

          report.sections.push({
            name: "Code Quality",
            status: qualStatus,
            findings: qualityFindings,
          });

          qualityFindings.forEach(f => {
            report.summary.totalIssues++;
            switch (f.severity) {
              case "MEDIUM": report.summary.medium++; break;
              case "LOW": report.summary.low++; break;
              case "INFO": report.summary.info++; break;
            }
          });
        }

        // Compliance scan section
        if (reportType === "compliance" || reportType === "full") {
          const complianceFindings: Array<{
            severity: string;
            category: string;
            description: string;
            recommendation?: string;
          }> = [];

          // Check for license
          const licenseFiles = ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE"];
          let hasLicense = false;
          for (const license of licenseFiles) {
            try {
              await fs.access(path.join(directory, license));
              hasLicense = true;
              break;
            } catch (e) {}
          }

          if (!hasLicense) {
            complianceFindings.push({
              severity: "MEDIUM",
              category: "Licensing",
              description: "No LICENSE file found",
              recommendation: "Add a LICENSE file specifying software license",
            });
          }

          // Check for security policy
          try {
            await fs.access(path.join(directory, "SECURITY.md"));
          } catch (e) {
            complianceFindings.push({
              severity: "LOW",
              category: "Security Policy",
              description: "No SECURITY.md file found",
              recommendation: "Add a SECURITY.md with vulnerability reporting guidelines",
            });
          }

          // Check for CONTRIBUTING guidelines
          try {
            await fs.access(path.join(directory, "CONTRIBUTING.md"));
          } catch (e) {
            complianceFindings.push({
              severity: "INFO",
              category: "Contributing",
              description: "No CONTRIBUTING.md found",
              recommendation: "Add contribution guidelines for open source projects",
            });
          }

          const compStatus = complianceFindings.filter(f => f.severity === "MEDIUM").length > 0 ? "warn" : "pass";

          report.sections.push({
            name: "Compliance & Documentation",
            status: compStatus,
            findings: complianceFindings,
          });

          complianceFindings.forEach(f => {
            report.summary.totalIssues++;
            switch (f.severity) {
              case "MEDIUM": report.summary.medium++; break;
              case "LOW": report.summary.low++; break;
              case "INFO": report.summary.info++; break;
            }
          });
        }

        // Calculate score (0-100)
        const weights = { critical: 20, high: 10, medium: 5, low: 2, info: 0.5 };
        const penalty = 
          report.summary.critical * weights.critical +
          report.summary.high * weights.high +
          report.summary.medium * weights.medium +
          report.summary.low * weights.low +
          report.summary.info * weights.info;
        report.summary.score = Math.max(0, Math.round(100 - penalty));

        // Add overall recommendations
        if (report.summary.score < 50) {
          report.recommendations.push("Critical: Security posture needs immediate attention");
        } else if (report.summary.score < 70) {
          report.recommendations.push("Address identified issues before production deployment");
        } else if (report.summary.score < 90) {
          report.recommendations.push("Good security baseline - address remaining issues for best practices");
        }

        // Format output
        let output: string;
        
        if (format === "markdown") {
          output = formatAsMarkdown(report, projectInfo);
        } else if (format === "html") {
          output = formatAsHtml(report, projectInfo);
        } else {
          output = JSON.stringify({ ...report, projectInfo }, null, 2);
        }

        // Save to file if requested
        if (outputFile) {
          await fs.writeFile(outputFile, output, "utf-8");
        }

        return {
          content: [{
            type: "text",
            text: outputFile 
              ? JSON.stringify({ message: `Report saved to ${outputFile}`, summary: report.summary }, null, 2)
              : output
          }]
        };
      } catch (e: any) {
        return {
          content: [{ type: "text", text: JSON.stringify({ error: e.message }, null, 2) }],
          isError: true
        };
      }
    }
  );
}

function formatAsMarkdown(report: any, projectInfo: any): string {
  const statusEmoji = { pass: "✅", warn: "⚠️", fail: "❌" };
  
  let md = `# CodeGuardian Security Report\n\n`;
  md += `**Generated:** ${report.metadata.generatedAt}\n`;
  md += `**Directory:** ${report.metadata.projectDirectory}\n`;
  md += `**Report Type:** ${report.metadata.reportType}\n`;
  md += `**Language:** ${projectInfo.language}${projectInfo.framework ? ` (${projectInfo.framework})` : ""}\n\n`;
  
  md += `## Summary\n\n`;
  md += `| Metric | Value |\n|--------|-------|\n`;
  md += `| **Score** | ${report.summary.score}/100 |\n`;
  md += `| Total Issues | ${report.summary.totalIssues} |\n`;
  md += `| Critical | ${report.summary.critical} |\n`;
  md += `| High | ${report.summary.high} |\n`;
  md += `| Medium | ${report.summary.medium} |\n`;
  md += `| Low | ${report.summary.low} |\n`;
  md += `| Info | ${report.summary.info} |\n\n`;
  
  for (const section of report.sections) {
    md += `## ${statusEmoji[section.status as keyof typeof statusEmoji]} ${section.name}\n\n`;
    
    if (section.findings.length === 0) {
      md += `No issues found.\n\n`;
    } else {
      md += `| Severity | Category | Description | Location |\n`;
      md += `|----------|----------|-------------|----------|\n`;
      
      for (const finding of section.findings) {
        const location = finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ""}` : "-";
        md += `| ${finding.severity} | ${finding.category} | ${finding.description} | ${location} |\n`;
      }
      md += `\n`;
    }
  }
  
  if (report.recommendations.length > 0) {
    md += `## Recommendations\n\n`;
    for (const rec of report.recommendations) {
      md += `- ${rec}\n`;
    }
  }
  
  return md;
}

function formatAsHtml(report: any, projectInfo: any): string {
  const severityColors: Record<string, string> = {
    CRITICAL: "#dc3545",
    HIGH: "#fd7e14",
    MEDIUM: "#ffc107",
    LOW: "#17a2b8",
    INFO: "#6c757d"
  };
  
  let html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>CodeGuardian Security Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; max-width: 1200px; margin: 0 auto; padding: 20px; background: #f5f5f5; }
    .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 20px; }
    .header h1 { margin: 0; }
    .meta { opacity: 0.9; font-size: 0.9em; margin-top: 10px; }
    .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 20px; }
    .summary-card { background: white; padding: 20px; border-radius: 8px; text-align: center; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    .summary-card .value { font-size: 2em; font-weight: bold; }
    .summary-card .label { color: #666; font-size: 0.9em; }
    .score { background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%); color: white; }
    .section { background: white; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    .section h2 { margin-top: 0; border-bottom: 2px solid #eee; padding-bottom: 10px; }
    .finding { border-left: 4px solid #ddd; padding: 10px 15px; margin: 10px 0; background: #f9f9f9; border-radius: 0 4px 4px 0; }
    .severity { display: inline-block; padding: 2px 8px; border-radius: 4px; color: white; font-size: 0.8em; font-weight: bold; }
    .location { color: #666; font-size: 0.9em; font-family: monospace; }
    .recommendations { background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; border-radius: 0 4px 4px 0; }
    .pass { color: #28a745; }
    .warn { color: #ffc107; }
    .fail { color: #dc3545; }
  </style>
</head>
<body>
  <div class="header">
    <h1>🛡️ CodeGuardian Security Report</h1>
    <div class="meta">
      <div>Generated: ${report.metadata.generatedAt}</div>
      <div>Directory: ${report.metadata.projectDirectory}</div>
      <div>Language: ${projectInfo.language}${projectInfo.framework ? ` (${projectInfo.framework})` : ""}</div>
    </div>
  </div>
  
  <div class="summary">
    <div class="summary-card score">
      <div class="value">${report.summary.score}/100</div>
      <div class="label">Security Score</div>
    </div>
    <div class="summary-card">
      <div class="value">${report.summary.totalIssues}</div>
      <div class="label">Total Issues</div>
    </div>
    <div class="summary-card">
      <div class="value" style="color: ${severityColors.CRITICAL}">${report.summary.critical}</div>
      <div class="label">Critical</div>
    </div>
    <div class="summary-card">
      <div class="value" style="color: ${severityColors.HIGH}">${report.summary.high}</div>
      <div class="label">High</div>
    </div>
    <div class="summary-card">
      <div class="value" style="color: ${severityColors.MEDIUM}">${report.summary.medium}</div>
      <div class="label">Medium</div>
    </div>
    <div class="summary-card">
      <div class="value" style="color: ${severityColors.LOW}">${report.summary.low}</div>
      <div class="label">Low</div>
    </div>
  </div>`;

  for (const section of report.sections) {
    const statusClass = section.status;
    const statusIcon = section.status === "pass" ? "✅" : section.status === "warn" ? "⚠️" : "❌";
    
    html += `
  <div class="section">
    <h2><span class="${statusClass}">${statusIcon}</span> ${section.name}</h2>`;
    
    if (section.findings.length === 0) {
      html += `<p>No issues found.</p>`;
    } else {
      for (const finding of section.findings) {
        const color = severityColors[finding.severity] || "#666";
        html += `
    <div class="finding" style="border-left-color: ${color}">
      <span class="severity" style="background: ${color}">${finding.severity}</span>
      <strong>${finding.category}</strong>: ${finding.description}
      ${finding.file ? `<div class="location">${finding.file}${finding.line ? `:${finding.line}` : ""}</div>` : ""}
    </div>`;
      }
    }
    
    html += `
  </div>`;
  }

  if (report.recommendations.length > 0) {
    html += `
  <div class="recommendations">
    <h3>📋 Recommendations</h3>
    <ul>`;
    for (const rec of report.recommendations) {
      html += `<li>${rec}</li>`;
    }
    html += `
    </ul>
  </div>`;
  }

  html += `
</body>
</html>`;

  return html;
}
