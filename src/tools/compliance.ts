import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs/promises";

// Logging compliance patterns with fix suggestions
const LOGGING_PATTERNS = [
  {
    pattern: /console\.log\s*\(/g,
    language: "javascript",
    message: "Direct console.log detected - may expose sensitive data in production",
    fix: {
      original: "console.log(data);",
      replacement: "logger.info('Operation completed', { data: sanitize(data) });",
      description: "Replace console.log with a structured logger that filters sensitive fields"
    }
  },
  {
    pattern: /console\.error\s*\(/g,
    language: "javascript",
    message: "Direct console.error detected - use structured error logging",
    fix: {
      original: "console.error(error);",
      replacement: "logger.error('Operation failed', { error: error.message, stack: error.stack });",
      description: "Use structured error logging to avoid exposing full error objects"
    }
  },
  {
    pattern: /System\.out\.println\s*\(/g,
    language: "java",
    message: "System.out.println detected - use a logging framework",
    fix: {
      original: "System.out.println(message);",
      replacement: "logger.info(message);",
      description: "Replace with SLF4J, Log4j2, or java.util.logging"
    }
  },
  {
    pattern: /System\.err\.println\s*\(/g,
    language: "java",
    message: "System.err.println detected - use structured error logging",
    fix: {
      original: "System.err.println(error);",
      replacement: "logger.error(\"Error occurred\", exception);",
      description: "Use a logging framework for proper error handling and log levels"
    }
  },
  {
    pattern: /fmt\.Println\s*\(/g,
    language: "go",
    message: "fmt.Println detected - use structured logging",
    fix: {
      original: "fmt.Println(message)",
      replacement: "log.Info().Str(\"message\", message).Msg(\"Operation\")",
      description: "Use zerolog, zap, or logrus for structured logging"
    }
  },
  {
    pattern: /fmt\.Printf\s*\(/g,
    language: "go",
    message: "fmt.Printf detected - use structured logging",
    fix: {
      original: "fmt.Printf(\"User: %s\\n\", user)",
      replacement: "log.Info().Str(\"user\", user).Msg(\"User action\")",
      description: "Use structured logging for better log aggregation"
    }
  },
  {
    pattern: /print\s*\(/g,
    language: "python",
    message: "print() detected - use logging module",
    fix: {
      original: "print(message)",
      replacement: "logging.info(message)",
      description: "Use Python's logging module for proper log levels and configuration"
    }
  },
  {
    pattern: /logging\.debug\([^)]*password|token|secret|key|credential/gi,
    language: "python",
    message: "Potential sensitive data in debug log",
    fix: {
      original: "logging.debug(f'Token: {token}')",
      replacement: "logging.debug('Token received: [REDACTED]')",
      description: "Never log sensitive credentials - redact or mask them"
    }
  },
  {
    pattern: /logger\.(info|debug|warn|error)\([^)]*password|token|secret|api_key|credential/gi,
    language: "any",
    message: "Potential sensitive data being logged",
    fix: {
      original: "logger.info(`User logged in with token: ${token}`)",
      replacement: "logger.info('User logged in', { userId: user.id })",
      description: "Remove sensitive data from logs - log only necessary identifiers"
    }
  },
  {
    pattern: /JSON\.stringify\([^)]*password|token|secret/gi,
    language: "javascript",
    message: "JSON.stringify may expose sensitive data in logs",
    fix: {
      original: "JSON.stringify(userWithPassword)",
      replacement: "JSON.stringify(omit(user, ['password', 'token']))",
      description: "Filter out sensitive fields before stringifying objects"
    }
  }
];

export function registerComplianceTools(server: McpServer) {
     server.tool(
        "check_logging_policy",
        {
            filePath: z.string().describe("Path to the file to check"),
        },
        async ({ filePath }) => {
             try {
                const content = await fs.readFile(filePath, "utf-8");
                const lines = content.split("\n");
                
                const findings: Array<{
                  line: number;
                  code: string;
                  language: string;
                  message: string;
                  fix: {
                    original: string;
                    replacement: string;
                    description: string;
                  };
                }> = [];
                
                // Detect language from file extension
                const ext = filePath.split('.').pop()?.toLowerCase() || '';
                const langMap: Record<string, string> = {
                  'js': 'javascript', 'ts': 'javascript', 'jsx': 'javascript', 'tsx': 'javascript',
                  'java': 'java',
                  'go': 'go',
                  'py': 'python'
                };
                const detectedLang = langMap[ext] || 'unknown';
                
                lines.forEach((line, idx) => {
                  for (const check of LOGGING_PATTERNS) {
                    // Skip patterns for other languages unless 'any'
                    if (check.language !== 'any' && check.language !== detectedLang) {
                      continue;
                    }
                    
                    if (check.pattern.test(line)) {
                      findings.push({
                        line: idx + 1,
                        code: line.trim().substring(0, 100),
                        language: check.language,
                        message: check.message,
                        fix: check.fix
                      });
                    }
                    // Reset regex lastIndex
                    check.pattern.lastIndex = 0;
                  }
                });
                
                const result = {
                  file: filePath,
                  detectedLanguage: detectedLang,
                  status: findings.length === 0 ? "PASSED" : "VIOLATION",
                  totalViolations: findings.length,
                  findings,
                  recommendations: findings.length > 0 ? [
                    "Use a structured logging library (Winston, Bunyan, Log4j2, zerolog, Python logging)",
                    "Configure log levels appropriately for different environments",
                    "Never log sensitive data (passwords, tokens, API keys, PII)",
                    "Use correlation IDs for distributed tracing",
                    "Implement log rotation and retention policies"
                  ] : []
                };
                
                return {
                  content: [{ 
                    type: "text", 
                    text: JSON.stringify(result, null, 2)
                  }]
                };
             } catch (e: any) {
                 return {
                     content: [{ type: "text", text: JSON.stringify({ error: `Error checking file ${filePath}: ${e.message}` }, null, 2) }],
                     isError: true
                 };
             }
        }
     );
}
