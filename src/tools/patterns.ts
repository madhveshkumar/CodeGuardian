import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "fs";
import * as path from "path";

// In-memory storage for custom patterns (in production, this would be persisted)
interface CustomPattern {
  id: string;
  name: string;
  description: string;
  pattern: string;
  severity: "high" | "medium" | "low";
  category: string;
  languages: string[];
  remediation?: string;
  createdAt: string;
  updatedAt: string;
}

// Default patterns file location
const PATTERNS_FILE = ".codeguardian/custom-patterns.json";

function loadPatterns(workspacePath: string): CustomPattern[] {
  const patternsPath = path.join(workspacePath, PATTERNS_FILE);
  try {
    if (fs.existsSync(patternsPath)) {
      const content = fs.readFileSync(patternsPath, "utf-8");
      return JSON.parse(content);
    }
  } catch (error) {
    // Return empty array if file doesn't exist or is invalid
  }
  return [];
}

function savePatterns(workspacePath: string, patterns: CustomPattern[]): void {
  const patternsPath = path.join(workspacePath, PATTERNS_FILE);
  const dir = path.dirname(patternsPath);
  
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  
  fs.writeFileSync(patternsPath, JSON.stringify(patterns, null, 2));
}

function generateId(): string {
  return `pattern_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
}

export function registerPatternTools(server: McpServer) {
  // Create a new custom security pattern
  server.tool(
    "create_custom_pattern",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      name: z.string().describe("Name of the pattern (e.g., 'Internal API Key Exposure')"),
      description: z.string().describe("Description of what this pattern detects"),
      pattern: z.string().describe("Regular expression pattern to match"),
      severity: z.enum(["high", "medium", "low"]).describe("Severity level"),
      category: z.string().describe("Category (e.g., 'secrets', 'injection', 'compliance')"),
      languages: z.array(z.string()).describe("Languages this pattern applies to (e.g., ['javascript', 'typescript'])"),
      remediation: z.string().optional().describe("Optional remediation advice")
    },
    async ({ workspacePath, name, description, pattern, severity, category, languages, remediation }) => {
      // Validate regex pattern
      try {
        new RegExp(pattern);
      } catch (error) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: `Invalid regular expression: ${(error as Error).message}`
            }, null, 2)
          }]
        };
      }

      const patterns = loadPatterns(workspacePath);
      
      // Check for duplicate names
      if (patterns.some(p => p.name.toLowerCase() === name.toLowerCase())) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: `Pattern with name '${name}' already exists`
            }, null, 2)
          }]
        };
      }

      const newPattern: CustomPattern = {
        id: generateId(),
        name,
        description,
        pattern,
        severity,
        category,
        languages,
        remediation,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };

      patterns.push(newPattern);
      savePatterns(workspacePath, patterns);

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: true,
            message: `Pattern '${name}' created successfully`,
            pattern: newPattern
          }, null, 2)
        }]
      };
    }
  );

  // List all custom patterns
  server.tool(
    "list_custom_patterns",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      category: z.string().optional().describe("Filter by category"),
      severity: z.enum(["high", "medium", "low"]).optional().describe("Filter by severity"),
      language: z.string().optional().describe("Filter by language")
    },
    async ({ workspacePath, category, severity, language }) => {
      let patterns = loadPatterns(workspacePath);

      // Apply filters
      if (category) {
        patterns = patterns.filter(p => p.category.toLowerCase() === category.toLowerCase());
      }
      if (severity) {
        patterns = patterns.filter(p => p.severity === severity);
      }
      if (language) {
        patterns = patterns.filter(p => p.languages.includes(language.toLowerCase()));
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            total: patterns.length,
            patterns: patterns.map(p => ({
              id: p.id,
              name: p.name,
              description: p.description,
              severity: p.severity,
              category: p.category,
              languages: p.languages
            }))
          }, null, 2)
        }]
      };
    }
  );

  // Delete a custom pattern
  server.tool(
    "delete_custom_pattern",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      patternId: z.string().describe("ID of the pattern to delete")
    },
    async ({ workspacePath, patternId }) => {
      const patterns = loadPatterns(workspacePath);
      const index = patterns.findIndex(p => p.id === patternId);

      if (index === -1) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: `Pattern with ID '${patternId}' not found`
            }, null, 2)
          }]
        };
      }

      const deleted = patterns.splice(index, 1)[0];
      savePatterns(workspacePath, patterns);

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: true,
            message: `Pattern '${deleted.name}' deleted successfully`
          }, null, 2)
        }]
      };
    }
  );

  // Update an existing pattern
  server.tool(
    "update_custom_pattern",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      patternId: z.string().describe("ID of the pattern to update"),
      name: z.string().optional().describe("New name"),
      description: z.string().optional().describe("New description"),
      pattern: z.string().optional().describe("New regex pattern"),
      severity: z.enum(["high", "medium", "low"]).optional().describe("New severity"),
      category: z.string().optional().describe("New category"),
      languages: z.array(z.string()).optional().describe("New languages list"),
      remediation: z.string().optional().describe("New remediation advice")
    },
    async ({ workspacePath, patternId, ...updates }) => {
      const patterns = loadPatterns(workspacePath);
      const index = patterns.findIndex(p => p.id === patternId);

      if (index === -1) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: `Pattern with ID '${patternId}' not found`
            }, null, 2)
          }]
        };
      }

      // Validate new regex if provided
      if (updates.pattern) {
        try {
          new RegExp(updates.pattern);
        } catch (error) {
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                success: false,
                error: `Invalid regular expression: ${(error as Error).message}`
              }, null, 2)
            }]
          };
        }
      }

      // Apply updates
      const existingPattern = patterns[index];
      patterns[index] = {
        ...existingPattern,
        ...Object.fromEntries(Object.entries(updates).filter(([_, v]) => v !== undefined)),
        updatedAt: new Date().toISOString()
      };

      savePatterns(workspacePath, patterns);

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: true,
            message: `Pattern '${patterns[index].name}' updated successfully`,
            pattern: patterns[index]
          }, null, 2)
        }]
      };
    }
  );

  // Scan with custom patterns
  server.tool(
    "scan_with_custom_patterns",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      targetPath: z.string().describe("File or directory to scan"),
      patternIds: z.array(z.string()).optional().describe("Specific pattern IDs to use (uses all if not specified)")
    },
    async ({ workspacePath, targetPath, patternIds }) => {
      let patterns = loadPatterns(workspacePath);

      if (patterns.length === 0) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: "No custom patterns defined. Use create_custom_pattern to add patterns."
            }, null, 2)
          }]
        };
      }

      // Filter to specific patterns if provided
      if (patternIds && patternIds.length > 0) {
        patterns = patterns.filter(p => patternIds.includes(p.id));
      }

      const results: Array<{
        pattern: string;
        severity: string;
        file: string;
        line: number;
        match: string;
        remediation?: string;
      }> = [];

      // Get files to scan
      const files = getFilesToScan(targetPath);

      for (const file of files) {
        try {
          const content = fs.readFileSync(file, "utf-8");
          const lines = content.split("\n");
          const ext = path.extname(file).toLowerCase();
          const language = getLanguageFromExt(ext);

          for (const pattern of patterns) {
            // Check if pattern applies to this file's language
            if (pattern.languages.length > 0 && language && !pattern.languages.includes(language)) {
              continue;
            }

            const regex = new RegExp(pattern.pattern, "gi");
            
            lines.forEach((line, index) => {
              const matches = line.match(regex);
              if (matches) {
                results.push({
                  pattern: pattern.name,
                  severity: pattern.severity,
                  file: path.relative(workspacePath, file),
                  line: index + 1,
                  match: matches[0].substring(0, 100), // Truncate long matches
                  remediation: pattern.remediation
                });
              }
            });
          }
        } catch (error) {
          // Skip files that can't be read
        }
      }

      // Group by severity
      const bySeverity = {
        high: results.filter(r => r.severity === "high"),
        medium: results.filter(r => r.severity === "medium"),
        low: results.filter(r => r.severity === "low")
      };

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            summary: {
              totalFindings: results.length,
              high: bySeverity.high.length,
              medium: bySeverity.medium.length,
              low: bySeverity.low.length,
              patternsUsed: patterns.length,
              filesScanned: files.length
            },
            findings: results
          }, null, 2)
        }]
      };
    }
  );

  // Export patterns to JSON
  server.tool(
    "export_custom_patterns",
    {
      workspacePath: z.string().describe("Path to the workspace/project root")
    },
    async ({ workspacePath }) => {
      const patterns = loadPatterns(workspacePath);

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            exportedAt: new Date().toISOString(),
            version: "1.0",
            patterns
          }, null, 2)
        }]
      };
    }
  );

  // Import patterns from JSON
  server.tool(
    "import_custom_patterns",
    {
      workspacePath: z.string().describe("Path to the workspace/project root"),
      patternsJson: z.string().describe("JSON string containing patterns to import"),
      overwrite: z.boolean().optional().describe("Whether to overwrite existing patterns with same name")
    },
    async ({ workspacePath, patternsJson, overwrite = false }) => {
      let importData: { patterns: CustomPattern[] };
      
      try {
        importData = JSON.parse(patternsJson);
      } catch (error) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: "Invalid JSON format"
            }, null, 2)
          }]
        };
      }

      if (!importData.patterns || !Array.isArray(importData.patterns)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              success: false,
              error: "Invalid format: expected { patterns: [...] }"
            }, null, 2)
          }]
        };
      }

      const existingPatterns = loadPatterns(workspacePath);
      let imported = 0;
      let skipped = 0;
      let updated = 0;

      for (const pattern of importData.patterns) {
        const existingIndex = existingPatterns.findIndex(
          p => p.name.toLowerCase() === pattern.name.toLowerCase()
        );

        if (existingIndex >= 0) {
          if (overwrite) {
            existingPatterns[existingIndex] = {
              ...pattern,
              id: existingPatterns[existingIndex].id,
              updatedAt: new Date().toISOString()
            };
            updated++;
          } else {
            skipped++;
          }
        } else {
          existingPatterns.push({
            ...pattern,
            id: generateId(),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          });
          imported++;
        }
      }

      savePatterns(workspacePath, existingPatterns);

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            success: true,
            imported,
            updated,
            skipped,
            total: existingPatterns.length
          }, null, 2)
        }]
      };
    }
  );
}

function getFilesToScan(targetPath: string): string[] {
  const files: string[] = [];
  
  if (!fs.existsSync(targetPath)) {
    return files;
  }

  const stats = fs.statSync(targetPath);
  
  if (stats.isFile()) {
    return [targetPath];
  }

  const scanDir = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      
      // Skip common non-source directories
      if (entry.isDirectory()) {
        if (!["node_modules", ".git", "dist", "build", "vendor", "__pycache__", ".venv", "venv"].includes(entry.name)) {
          scanDir(fullPath);
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if ([".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".java", ".kt", ".swift", ".rs", ".rb", ".php", ".cs", ".cpp", ".c", ".h"].includes(ext)) {
          files.push(fullPath);
        }
      }
    }
  };

  scanDir(targetPath);
  return files;
}

function getLanguageFromExt(ext: string): string | null {
  const langMap: Record<string, string> = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".swift": "swift",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".cpp": "cpp",
    ".c": "c"
  };
  return langMap[ext] || null;
}
