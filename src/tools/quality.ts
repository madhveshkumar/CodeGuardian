import { z } from "zod";
import { executeCommand } from "../utils/shell.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs/promises";

// Quality issue patterns with fix suggestions
const QUALITY_PATTERNS = [
  {
    pattern: /TODO|FIXME|HACK|XXX/g,
    type: "todo",
    message: "Unresolved TODO/FIXME comment",
    fix: {
      description: "Address the TODO or create a tracked issue",
      suggestion: "// ISSUE-123: Tracked in issue tracker for later implementation"
    }
  },
  {
    pattern: /console\.log\s*\(/g,
    type: "debug",
    message: "Debug console.log statement",
    fix: {
      description: "Replace with proper logging",
      suggestion: "logger.debug('message', { context }); // Use structured logging"
    }
  },
  {
    pattern: /debugger;/g,
    type: "debug",
    message: "Debugger statement left in code",
    fix: {
      description: "Remove debugger statement",
      suggestion: "// Remove this line before production"
    }
  },
  {
    pattern: /\/\/\s*@ts-ignore/g,
    type: "typescript",
    message: "TypeScript error suppressed with @ts-ignore",
    fix: {
      description: "Fix the type error or use @ts-expect-error with explanation",
      suggestion: "// @ts-expect-error - Explanation of why this is needed"
    }
  },
  {
    pattern: /any(?=\s*[;,)\]}]|$)/gm,
    type: "typescript",
    message: "Usage of 'any' type",
    fix: {
      description: "Replace with proper type",
      suggestion: "unknown // Or define a proper interface/type"
    }
  },
  {
    pattern: /\.then\s*\([^)]*\)\s*$/gm,
    type: "async",
    message: "Promise chain without error handling",
    fix: {
      description: "Add .catch() or use async/await with try-catch",
      suggestion: ".then(result => { ... }).catch(error => { logger.error(error); })"
    }
  },
  {
    pattern: /catch\s*\(\s*\w*\s*\)\s*\{\s*\}/g,
    type: "error-handling",
    message: "Empty catch block swallows errors",
    fix: {
      description: "Handle or log the error",
      suggestion: "catch (error) {\n  logger.error('Operation failed:', error);\n  // Handle appropriately\n}"
    }
  },
  {
    pattern: /==(?!=)/g,
    type: "equality",
    message: "Loose equality (==) used instead of strict equality (===)",
    fix: {
      description: "Use strict equality",
      suggestion: "=== // Always use strict equality"
    }
  },
  {
    pattern: /!=(?!=)/g,
    type: "equality",
    message: "Loose inequality (!=) used instead of strict inequality (!==)",
    fix: {
      description: "Use strict inequality",
      suggestion: "!== // Always use strict inequality"
    }
  },
  {
    pattern: /var\s+\w+/g,
    type: "declaration",
    message: "Using 'var' instead of 'let' or 'const'",
    fix: {
      description: "Use const for constants, let for variables",
      suggestion: "const // For values that don't change\nlet // For values that may change"
    }
  }
];

export function registerQualityTools(server: McpServer) {
    server.tool(
        "analyze_code_quality",
        {
            filePath: z.string().describe("Path to the file to analyze"),
            language: z.enum(["javascript", "typescript", "python", "go", "java"]).describe("Language of the file"),
        },
        async ({ filePath, language }) => {
            // Check if file exists
            try {
                await fs.access(filePath);
            } catch {
                 return {
                    content: [{ type: "text", text: JSON.stringify({ error: `File not found: ${filePath}` }, null, 2) }],
                    isError: true
                };
            }

            const content = await fs.readFile(filePath, "utf-8");
            const lines = content.split("\n");
            const lineCount = lines.length;
            
            // Find quality issues with fix suggestions
            const findings: Array<{
              line: number;
              type: string;
              message: string;
              code: string;
              fix: {
                description: string;
                suggestion: string;
              };
            }> = [];
            
            // Only apply JS/TS patterns for those languages
            const jsPatterns = ["javascript", "typescript"].includes(language);
            
            lines.forEach((line, idx) => {
              for (const pattern of QUALITY_PATTERNS) {
                // Skip JS-specific patterns for other languages
                if (!jsPatterns && ["typescript", "equality", "declaration", "async"].includes(pattern.type)) {
                  continue;
                }
                
                if (pattern.pattern.test(line)) {
                  findings.push({
                    line: idx + 1,
                    type: pattern.type,
                    message: pattern.message,
                    code: line.trim().substring(0, 80),
                    fix: pattern.fix
                  });
                }
                // Reset regex lastIndex
                pattern.pattern.lastIndex = 0;
              }
            });
            
            // Calculate metrics
            const emptyLines = lines.filter(l => l.trim() === "").length;
            const commentLines = lines.filter(l => l.trim().startsWith("//") || l.trim().startsWith("#") || l.trim().startsWith("/*")).length;
            const codeLines = lineCount - emptyLines - commentLines;
            
            let toolOutput = "";
            let command = "";

            // Attempt to run language specific tools if available
            try {
                if (language === "javascript" || language === "typescript") {
                     command = `npx eslint "${filePath}" --format json`;
                } else if (language === "python") {
                    command = `pylint "${filePath}" --output-format=json`;
                } else if (language === "go") {
                    command = `golint "${filePath}"`;
                }
                
                if (command) {
                    const { stdout, stderr } = await executeCommand(command);
                    toolOutput = stdout || stderr;
                }
            } catch (e) {
                toolOutput = "";
            }

            // Group findings by type
            const summary = findings.reduce((acc, f) => {
              acc[f.type] = (acc[f.type] || 0) + 1;
              return acc;
            }, {} as Record<string, number>);

            return {
                content: [{ 
                    type: "text", 
                    text: JSON.stringify({
                      file: filePath,
                      language,
                      metrics: {
                        totalLines: lineCount,
                        codeLines,
                        emptyLines,
                        commentLines,
                        commentRatio: (commentLines / codeLines * 100).toFixed(1) + "%"
                      },
                      qualityIssues: {
                        total: findings.length,
                        byType: summary
                      },
                      findings: findings.slice(0, 50), // Limit to 50 findings
                      staticAnalysis: toolOutput ? "See raw output" : "Tool not available",
                      rawToolOutput: toolOutput || undefined
                    }, null, 2)
                }]
            };
        }
    );
}
