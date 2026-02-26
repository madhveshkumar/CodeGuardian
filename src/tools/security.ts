import { z } from "zod";
import { executeCommand } from "../utils/shell.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs/promises";
import path from "path";

// CSRF patterns with fix suggestions
const CSRF_PATTERNS = [
  { pattern: /csrf|xsrf/i, type: "CSRF Token Reference", fix: null },
  { 
    pattern: /<form[^>]*method\s*=\s*["']post["'][^>]*>/gi, 
    type: "POST Form",
    fix: {
      description: "Add CSRF token to form",
      suggestion: '<form method="post">\n  <input type="hidden" name="_csrf" value="{{csrfToken}}">\n  <!-- form fields -->\n</form>'
    }
  },
  { 
    pattern: /fetch\s*\([^)]*method\s*:\s*["'](POST|PUT|DELETE|PATCH)["']/gi, 
    type: "Fetch API Mutation",
    fix: {
      description: "Add CSRF header to fetch request",
      suggestion: `fetch(url, {
  method: 'POST',
  headers: {
    'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content,
    'Content-Type': 'application/json'
  },
  body: JSON.stringify(data)
})`
    }
  },
  { 
    pattern: /\.post\s*\(|\.put\s*\(|\.delete\s*\(|\.patch\s*\(/gi, 
    type: "HTTP Client Mutation",
    fix: {
      description: "Add CSRF token to axios/HTTP client",
      suggestion: `axios.post(url, data, {
  headers: { 'X-CSRF-Token': csrfToken }
})`
    }
  },
  { pattern: /X-CSRF-Token|X-XSRF-Token|csrf_token|_csrf/gi, type: "CSRF Header/Field", fix: null },
];

// Bug bounty patterns with fix suggestions (OWASP Top 10 + common vulnerabilities)
const BUGBOUNTY_PATTERNS = [
  // Injection
  { 
    pattern: /eval\s*\(/g, 
    severity: "HIGH", 
    category: "Code Injection", 
    description: "eval() usage detected",
    fix: {
      original: "eval(userInput)",
      replacement: "JSON.parse(userInput) // For JSON data\n// Or use Function constructor with caution:\n// const fn = new Function('return ' + safeExpression)",
      description: "Replace eval() with safer alternatives like JSON.parse() for data or AST-based parsing"
    }
  },
  { 
    pattern: /exec\s*\(/g, 
    severity: "HIGH", 
    category: "Command Injection", 
    description: "exec() usage detected",
    fix: {
      original: "exec(command + userInput)",
      replacement: `execFile('command', [sanitizedArg1, sanitizedArg2], { shell: false })`,
      description: "Use execFile() with an array of arguments instead of exec() with string concatenation"
    }
  },
  { 
    pattern: /child_process/g, 
    severity: "MEDIUM", 
    category: "Command Injection", 
    description: "child_process import",
    fix: {
      original: "const { exec } = require('child_process')",
      replacement: `const { execFile, spawn } = require('child_process');
// Always use execFile with arguments array:
execFile('ls', ['-la', sanitizedPath], { shell: false }, callback);`,
      description: "Prefer execFile/spawn with shell: false over exec"
    }
  },
  { 
    pattern: /subprocess|os\.system|os\.popen/g, 
    severity: "HIGH", 
    category: "Command Injection", 
    description: "Python command execution",
    fix: {
      original: "os.system(f'command {user_input}')",
      replacement: `import subprocess
subprocess.run(['command', sanitized_arg], shell=False, check=True)`,
      description: "Use subprocess.run() with a list of arguments and shell=False"
    }
  },
  { 
    pattern: /Runtime\.getRuntime\(\)\.exec/g, 
    severity: "HIGH", 
    category: "Command Injection", 
    description: "Java Runtime exec",
    fix: {
      original: "Runtime.getRuntime().exec(\"cmd \" + userInput)",
      replacement: `ProcessBuilder pb = new ProcessBuilder("cmd", sanitizedArg);
pb.redirectErrorStream(true);
Process process = pb.start();`,
      description: "Use ProcessBuilder with separate arguments instead of Runtime.exec with concatenated strings"
    }
  },
  
  // SQL Injection
  { 
    pattern: /\+\s*["'].*SELECT|INSERT|UPDATE|DELETE/gi, 
    severity: "CRITICAL", 
    category: "SQL Injection", 
    description: "String concatenation in SQL",
    fix: {
      original: '"SELECT * FROM users WHERE id = " + userId',
      replacement: `// Node.js (mysql2)
const [rows] = await connection.execute('SELECT * FROM users WHERE id = ?', [userId]);

// Python (psycopg2)
cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))

// Java (PreparedStatement)
PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
stmt.setInt(1, userId);`,
      description: "Use parameterized queries or prepared statements"
    }
  },
  { 
    pattern: /f["'].*SELECT|INSERT|UPDATE|DELETE/gi, 
    severity: "CRITICAL", 
    category: "SQL Injection", 
    description: "F-string in SQL (Python)",
    fix: {
      original: 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
      replacement: `cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))`,
      description: "Use parameterized queries with %s placeholders instead of f-strings"
    }
  },
  { 
    pattern: /\$\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE)/gi, 
    severity: "CRITICAL", 
    category: "SQL Injection", 
    description: "Template literal in SQL",
    fix: {
      original: '`SELECT * FROM users WHERE id = ${userId}`',
      replacement: `// Using parameterized query
await db.query('SELECT * FROM users WHERE id = $1', [userId]);`,
      description: "Use parameterized queries instead of template literals"
    }
  },
  
  // XSS
  { 
    pattern: /innerHTML\s*=/g, 
    severity: "HIGH", 
    category: "XSS", 
    description: "innerHTML assignment",
    fix: {
      original: "element.innerHTML = userInput",
      replacement: `// Option 1: Use textContent for plain text
element.textContent = userInput;

// Option 2: Use DOMPurify for HTML
import DOMPurify from 'dompurify';
element.innerHTML = DOMPurify.sanitize(userInput);`,
      description: "Use textContent for plain text or DOMPurify for sanitized HTML"
    }
  },
  { 
    pattern: /document\.write\s*\(/g, 
    severity: "HIGH", 
    category: "XSS", 
    description: "document.write usage",
    fix: {
      original: "document.write(userContent)",
      replacement: `// Use DOM manipulation instead
const div = document.createElement('div');
div.textContent = userContent;
document.body.appendChild(div);`,
      description: "Avoid document.write; use DOM manipulation methods instead"
    }
  },
  { 
    pattern: /dangerouslySetInnerHTML/g, 
    severity: "MEDIUM", 
    category: "XSS", 
    description: "React dangerouslySetInnerHTML",
    fix: {
      original: '<div dangerouslySetInnerHTML={{__html: userInput}} />',
      replacement: `import DOMPurify from 'dompurify';

// Sanitize before rendering
<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(userInput)}} />

// Or better - avoid innerHTML entirely
<div>{userInput}</div>`,
      description: "Sanitize with DOMPurify or avoid dangerouslySetInnerHTML entirely"
    }
  },
  { 
    pattern: /v-html\s*=/g, 
    severity: "MEDIUM", 
    category: "XSS", 
    description: "Vue v-html directive",
    fix: {
      original: '<div v-html="userInput"></div>',
      replacement: `<!-- Use v-text for plain text -->
<div v-text="userInput"></div>

<!-- Or sanitize with DOMPurify -->
<div v-html="sanitizedHtml"></div>

<script>
import DOMPurify from 'dompurify';
computed: {
  sanitizedHtml() { return DOMPurify.sanitize(this.userInput); }
}
</script>`,
      description: "Use v-text for plain text or sanitize HTML with DOMPurify"
    }
  },
  { 
    pattern: /\[innerHTML\]/g, 
    severity: "MEDIUM", 
    category: "XSS", 
    description: "Angular innerHTML binding",
    fix: {
      original: '<div [innerHTML]="userInput"></div>',
      replacement: `<!-- Use text interpolation for plain text -->
<div>{{userInput}}</div>

<!-- Or use Angular's DomSanitizer -->
import { DomSanitizer } from '@angular/platform-browser';
constructor(private sanitizer: DomSanitizer) {}
sanitizedHtml = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(userInput));`,
      description: "Use text interpolation or DomSanitizer with DOMPurify"
    }
  },
  
  // SSRF
  { 
    pattern: /fetch\s*\(\s*(?:req\.|request\.|params\.|query\.)/g, 
    severity: "HIGH", 
    category: "SSRF", 
    description: "User-controlled fetch URL",
    fix: {
      original: "fetch(req.query.url)",
      replacement: `// Validate and whitelist URLs
const ALLOWED_DOMAINS = ['api.trusted.com', 'cdn.example.com'];

function validateUrl(userUrl) {
  const url = new URL(userUrl);
  if (!ALLOWED_DOMAINS.includes(url.hostname)) {
    throw new Error('Domain not allowed');
  }
  // Block internal IPs
  if (url.hostname.match(/^(10\\.|172\\.(1[6-9]|2|3[01])\\.|192\\.168\\.|127\\.|localhost)/)) {
    throw new Error('Internal URLs not allowed');
  }
  return url.toString();
}

fetch(validateUrl(req.query.url))`,
      description: "Validate URLs against a whitelist and block internal IP ranges"
    }
  },
  { 
    pattern: /axios\s*\.\s*get\s*\(\s*(?:req\.|request\.|params\.)/g, 
    severity: "HIGH", 
    category: "SSRF", 
    description: "User-controlled axios URL",
    fix: {
      original: "axios.get(req.params.url)",
      replacement: `// Use URL validation
const validatedUrl = validateAndSanitizeUrl(req.params.url);
axios.get(validatedUrl)`,
      description: "Validate and sanitize user-provided URLs before making requests"
    }
  },
  { 
    pattern: /requests\.get\s*\(\s*(?:request\.|params\.)/g, 
    severity: "HIGH", 
    category: "SSRF", 
    description: "Python requests with user input",
    fix: {
      original: "requests.get(request.args.get('url'))",
      replacement: `from urllib.parse import urlparse

ALLOWED_HOSTS = ['api.trusted.com']

def validate_url(url):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError('Host not allowed')
    return url

requests.get(validate_url(request.args.get('url')))`,
      description: "Validate URLs against allowed hosts before making requests"
    }
  },
  
  // Path Traversal
  { 
    pattern: /\.\.\/|\.\.\\|%2e%2e/gi, 
    severity: "HIGH", 
    category: "Path Traversal", 
    description: "Directory traversal pattern",
    fix: {
      original: "readFile(basePath + userInput)",
      replacement: `const path = require('path');

function safePath(basePath, userInput) {
  const fullPath = path.resolve(basePath, userInput);
  if (!fullPath.startsWith(path.resolve(basePath))) {
    throw new Error('Path traversal detected');
  }
  return fullPath;
}

readFile(safePath(basePath, userInput))`,
      description: "Resolve paths and verify they stay within the allowed base directory"
    }
  },
  { 
    pattern: /path\.join\s*\([^)]*(?:req\.|request\.|params\.)/g, 
    severity: "MEDIUM", 
    category: "Path Traversal", 
    description: "User input in path.join",
    fix: {
      original: "path.join(uploadDir, req.params.filename)",
      replacement: `const safePath = path.resolve(uploadDir, path.basename(req.params.filename));
if (!safePath.startsWith(path.resolve(uploadDir))) {
  throw new Error('Invalid path');
}`,
      description: "Use path.basename() and verify resolved path stays in allowed directory"
    }
  },
  
  // Hardcoded Secrets
  { 
    pattern: /(?:password|passwd|pwd|secret|api_key|apikey|token|auth)\s*[=:]\s*["'][^"']{8,}["']/gi, 
    severity: "CRITICAL", 
    category: "Hardcoded Secret", 
    description: "Potential hardcoded credential",
    fix: {
      original: 'const API_KEY = "sk-1234567890abcdef"',
      replacement: `// Use environment variables
const API_KEY = process.env.API_KEY;

// Or use a secrets manager
const { SecretsManager } = require('@aws-sdk/client-secrets-manager');
const secret = await secretsManager.getSecretValue({ SecretId: 'api-key' });`,
      description: "Store secrets in environment variables or a secrets manager"
    }
  },
  { 
    pattern: /(?:AWS|AZURE|GCP|GITHUB|GITLAB)_[A-Z_]*(?:KEY|SECRET|TOKEN)\s*[=:]/gi, 
    severity: "CRITICAL", 
    category: "Hardcoded Secret", 
    description: "Cloud provider credential",
    fix: {
      original: 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI..."',
      replacement: `# Use AWS credential providers
# Option 1: Environment variables (set outside code)
export AWS_SECRET_ACCESS_KEY="..." 

# Option 2: AWS credentials file (~/.aws/credentials)
# Option 3: IAM roles for EC2/ECS/Lambda

# In code:
const client = new S3Client({}); // Auto-loads credentials`,
      description: "Use IAM roles, credential files, or environment variables for cloud credentials"
    }
  },
  
  // Insecure Crypto
  { 
    pattern: /MD5|SHA1(?!-)|DES(?!C)|RC4/gi, 
    severity: "MEDIUM", 
    category: "Weak Cryptography", 
    description: "Weak hash/cipher algorithm",
    fix: {
      original: "crypto.createHash('md5').update(data).digest('hex')",
      replacement: `// For hashing (non-password)
crypto.createHash('sha256').update(data).digest('hex');

// For password hashing
const bcrypt = require('bcrypt');
const hash = await bcrypt.hash(password, 12);

// For encryption
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);`,
      description: "Use SHA-256+ for hashing, bcrypt/argon2 for passwords, AES-256-GCM for encryption"
    }
  },
  { 
    pattern: /Math\.random\s*\(/g, 
    severity: "LOW", 
    category: "Weak Randomness", 
    description: "Math.random for security context",
    fix: {
      original: "const token = Math.random().toString(36)",
      replacement: `const crypto = require('crypto');
const token = crypto.randomBytes(32).toString('hex');`,
      description: "Use crypto.randomBytes() for security-sensitive random values"
    }
  },
  
  // Broken Access Control
  { 
    pattern: /isAdmin\s*[=:]\s*(?:req\.|request\.|params\.)/g, 
    severity: "HIGH", 
    category: "Broken Access Control", 
    description: "User-controlled admin flag",
    fix: {
      original: "const isAdmin = req.body.isAdmin",
      replacement: `// Get role from authenticated session/token, never from user input
const isAdmin = req.user.roles.includes('admin');

// Verify against database
const user = await User.findById(req.user.id);
const isAdmin = user.role === 'admin';`,
      description: "Derive admin status from authenticated session, never from user input"
    }
  },
  { 
    pattern: /role\s*[=:]\s*(?:req\.|request\.|params\.)/g, 
    severity: "HIGH", 
    category: "Broken Access Control", 
    description: "User-controlled role",
    fix: {
      original: "user.role = req.body.role",
      replacement: `// Validate role changes with proper authorization
if (!req.user.permissions.includes('manage_roles')) {
  throw new ForbiddenError('Cannot modify roles');
}
const allowedRoles = ['user', 'moderator']; // Admin can only be set internally
if (!allowedRoles.includes(req.body.role)) {
  throw new BadRequestError('Invalid role');
}`,
      description: "Validate role changes with proper authorization checks"
    }
  },
  
  // Insecure Deserialization
  { 
    pattern: /pickle\.loads|yaml\.load\s*\([^)]*Loader/g, 
    severity: "CRITICAL", 
    category: "Insecure Deserialization", 
    description: "Unsafe deserialization (Python)",
    fix: {
      original: "data = pickle.loads(user_input)",
      replacement: `# Use JSON for untrusted data
import json
data = json.loads(user_input)

# If YAML is needed, use safe_load
import yaml
data = yaml.safe_load(user_input)

# If pickle is required, verify with HMAC first
import hmac
if hmac.compare_digest(signature, expected_sig):
    data = pickle.loads(verified_data)`,
      description: "Use JSON or yaml.safe_load for untrusted data; verify signatures before deserializing"
    }
  },
  { 
    pattern: /ObjectInputStream|readObject\s*\(/g, 
    severity: "HIGH", 
    category: "Insecure Deserialization", 
    description: "Java deserialization",
    fix: {
      original: "ObjectInputStream ois = new ObjectInputStream(input);",
      replacement: `// Use JSON instead
ObjectMapper mapper = new ObjectMapper();
MyClass obj = mapper.readValue(input, MyClass.class);

// If Java serialization is needed, use a whitelist filter
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "com.myapp.*;!*"
);
ois.setObjectInputFilter(filter);`,
      description: "Use JSON serialization or implement ObjectInputFilter whitelist"
    }
  },
  { 
    pattern: /unserialize\s*\(/g, 
    severity: "HIGH", 
    category: "Insecure Deserialization", 
    description: "PHP unserialize",
    fix: {
      original: "$data = unserialize($user_input);",
      replacement: `// Use JSON instead
$data = json_decode($user_input, true);

// If unserialize is needed, use allowed_classes
$data = unserialize($input, ['allowed_classes' => ['SafeClass']]);`,
      description: "Use json_decode or unserialize with allowed_classes whitelist"
    }
  },
  
  // Open Redirect
  { 
    pattern: /(?:redirect|location)\s*[=:]\s*(?:req\.|request\.|params\.|query\.)/gi, 
    severity: "MEDIUM", 
    category: "Open Redirect", 
    description: "User-controlled redirect",
    fix: {
      original: "res.redirect(req.query.returnUrl)",
      replacement: `const ALLOWED_REDIRECTS = ['/dashboard', '/profile', '/settings'];

function safeRedirect(url) {
  // Only allow relative URLs or whitelisted paths
  if (url.startsWith('/') && !url.startsWith('//')) {
    if (ALLOWED_REDIRECTS.includes(url) || url.startsWith('/app/')) {
      return url;
    }
  }
  return '/dashboard'; // Default safe redirect
}

res.redirect(safeRedirect(req.query.returnUrl))`,
      description: "Validate redirects against a whitelist or allow only relative paths"
    }
  },
  
  // Debug/Dev leftovers
  { 
    pattern: /console\.log|print\s*\(|fmt\.Print|System\.out\.print/g, 
    severity: "LOW", 
    category: "Debug Code", 
    description: "Debug statement in code",
    fix: {
      original: "console.log('User data:', userData)",
      replacement: `// Use a proper logger with levels
const logger = require('winston'); // or pino, bunyan
logger.debug('User data:', { userId: userData.id }); // Don't log sensitive data

// In production, set LOG_LEVEL=info to hide debug logs`,
      description: "Replace console.log with a proper logging library with configurable levels"
    }
  },
  { 
    pattern: /TODO|FIXME|HACK|XXX/g, 
    severity: "INFO", 
    category: "Code Quality", 
    description: "Developer note found",
    fix: {
      original: "// TODO: implement proper validation",
      replacement: `// Create a ticket/issue to track this work
// Then implement the fix or remove the comment`,
      description: "Address TODOs before production or create tracked issues"
    }
  },
];

export function registerSecurityTools(server: McpServer) {
  server.tool(
    "security_vulnerability_scan",
    {
      directory: z.string().describe("Project directory to scan"),
      language: z.enum(["javascript", "typescript", "python", "go", "java", "rust"]).describe("Project language"),
    },
    async ({ directory, language }) => {
      let command = "";
      
      switch(language) {
        case "javascript":
        case "typescript":
          command = "npm audit --json";
          break;
        case "go":
          command = "govulncheck ./...";
          break;
        case "python":
          command = "bandit -r . -f json";
          break;
        case "java":
             // Using Maven dependency check as a common example. Assumes 'mvn' is in path.
             command = "mvn org.owasp:dependency-check-maven:check -Dformat=JSON";
             break;
        case "rust":
             command = "cargo audit --json";
             break;
        // Add more tools as needed
        default:
          return {
            content: [{ type: "text", text: `Security scan not implemented for ${language} yet.` }],
            isError: true
          };
      }

      const { stdout, stderr } = await executeCommand(command, directory);
      
      return {
        content: [
          { type: "text", text: `Scan results for ${language}:\n${stdout || stderr}` }
        ]
      };
    }
  );

  server.tool(
    "detect_secret_exposure",
    {
      path: z.string().describe("File path to check for secrets"),
    },
    async ({ path }) => {
        // Minimal regex-based secret detection (placeholder for more robust tool like truffleshog)
        // In a real scenario, integrate with a proper tool.
        const command = `grep -nE "password|secret|api_key|access_token" "${path}"`;
        const { stdout } = await executeCommand(command);
        
        if (stdout) {
            return {
                content: [{ type: "text", text: `POTENTIAL SECRETS FOUND in ${path}:\n${stdout}` }],
                isError: true // Treat finding secrets as an error/alert
            };
        }
        
        return {
            content: [{ type: "text", text: `No obvious secrets found in ${path} using basic pattern matching.` }]
        };
    }
  );

  // CSRF Detection Tool
  server.tool(
    "detect_csrf_vulnerabilities",
    {
      filePath: z.string().describe("Path to the file or directory to scan for CSRF issues"),
    },
    async ({ filePath }) => {
      const results: Array<{
        file: string;
        line: number;
        type: string;
        code: string;
        fix?: { description: string; suggestion: string };
      }> = [];
      
      async function scanFile(file: string) {
        try {
          const content = await fs.readFile(file, "utf-8");
          const lines = content.split("\n");
          
          // Check for forms without CSRF tokens
          const hasPostForms = CSRF_PATTERNS[1].pattern.test(content);
          const hasCSRFToken = CSRF_PATTERNS[0].pattern.test(content) || CSRF_PATTERNS[4].pattern.test(content);
          
          if (hasPostForms && !hasCSRFToken) {
            results.push({
              file,
              line: 0,
              type: "Missing CSRF Protection",
              code: "POST form detected WITHOUT CSRF token protection",
              fix: CSRF_PATTERNS[1].fix || undefined
            });
          }
          
          // Check for mutation requests
          lines.forEach((line, idx) => {
            CSRF_PATTERNS.forEach(({ pattern, type, fix }) => {
              if (pattern.test(line) && type !== "CSRF Token Reference" && type !== "CSRF Header/Field") {
                results.push({
                  file,
                  line: idx + 1,
                  type,
                  code: line.trim().substring(0, 80),
                  fix: fix || undefined
                });
              }
              // Reset regex lastIndex for global patterns
              pattern.lastIndex = 0;
            });
          });
        } catch (e) {
          // Skip unreadable files
        }
      }
      
      async function scanDirectory(dir: string) {
        const entries = await fs.readdir(dir, { withFileTypes: true });
        for (const entry of entries) {
          const fullPath = path.join(dir, entry.name);
          if (entry.isDirectory() && !entry.name.startsWith(".") && entry.name !== "node_modules") {
            await scanDirectory(fullPath);
          } else if (entry.isFile() && /\.(js|ts|jsx|tsx|py|java|go|php|html)$/.test(entry.name)) {
            await scanFile(fullPath);
          }
        }
      }
      
      try {
        const stat = await fs.stat(filePath);
        if (stat.isDirectory()) {
          await scanDirectory(filePath);
        } else {
          await scanFile(filePath);
        }
        
        if (results.length === 0) {
          return {
            content: [{ type: "text", text: JSON.stringify({ 
              status: "clean",
              message: `✅ No CSRF vulnerabilities detected in ${filePath}` 
            }, null, 2) }]
          };
        }
        
        return {
          content: [{ 
            type: "text", 
            text: JSON.stringify({
              status: "vulnerabilities_found",
              total: results.length,
              findings: results,
              globalRecommendations: [
                "Implement CSRF tokens for all state-changing operations",
                "Use SameSite=Strict or SameSite=Lax cookie attribute",
                "Validate Origin/Referer headers on the server"
              ]
            }, null, 2)
          }]
        };
      } catch (e: any) {
        return {
          content: [{ type: "text", text: `Error scanning: ${e.message}` }],
          isError: true
        };
      }
    }
  );

  // Bug Bounty Comprehensive Scan
  server.tool(
    "bugbounty_scan",
    {
      directory: z.string().describe("Directory to scan for security vulnerabilities"),
      severity: z.enum(["all", "critical", "high", "medium", "low"]).optional().describe("Minimum severity to report (default: all)"),
    },
    async ({ directory, severity = "all" }) => {
      const severityOrder = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
      const minSeverityIndex = severity === "all" ? 0 : severityOrder.indexOf(severity.toUpperCase());
      
      const findings: Array<{
        file: string;
        line: number;
        severity: string;
        category: string;
        description: string;
        code: string;
        fix?: {
          original: string;
          replacement: string;
          description: string;
        };
      }> = [];
      
      async function scanFile(file: string) {
        try {
          const content = await fs.readFile(file, "utf-8");
          const lines = content.split("\n");
          
          lines.forEach((line, idx) => {
            BUGBOUNTY_PATTERNS.forEach(({ pattern, severity: sev, category, description, fix }) => {
              const sevIndex = severityOrder.indexOf(sev);
              if (sevIndex >= minSeverityIndex && pattern.test(line)) {
                findings.push({
                  file,
                  line: idx + 1,
                  severity: sev,
                  category,
                  description,
                  code: line.trim().substring(0, 100),
                  fix: fix || undefined
                });
              }
              // Reset regex lastIndex for global patterns
              pattern.lastIndex = 0;
            });
          });
        } catch (e) {
          // Skip unreadable files
        }
      }
      
      async function scanDirectory(dir: string) {
        try {
          const entries = await fs.readdir(dir, { withFileTypes: true });
          for (const entry of entries) {
            const fullPath = path.join(dir, entry.name);
            if (entry.isDirectory() && !entry.name.startsWith(".") && entry.name !== "node_modules" && entry.name !== "vendor" && entry.name !== "dist" && entry.name !== "build") {
              await scanDirectory(fullPath);
            } else if (entry.isFile() && /\.(js|ts|jsx|tsx|py|java|go|php|rb|cs|swift|kt|rs)$/.test(entry.name)) {
              await scanFile(fullPath);
            }
          }
        } catch (e) {
          // Skip inaccessible directories
        }
      }
      
      try {
        await scanDirectory(directory);
        
        if (findings.length === 0) {
          return {
            content: [{ type: "text", text: JSON.stringify({
              status: "clean",
              message: `✅ No vulnerabilities found in ${directory} (minimum severity: ${severity})`
            }, null, 2) }]
          };
        }
        
        // Group by severity
        const summary = {
          CRITICAL: findings.filter(f => f.severity === "CRITICAL").length,
          HIGH: findings.filter(f => f.severity === "HIGH").length,
          MEDIUM: findings.filter(f => f.severity === "MEDIUM").length,
          LOW: findings.filter(f => f.severity === "LOW").length,
          INFO: findings.filter(f => f.severity === "INFO").length
        };
        
        return {
          content: [{ 
            type: "text", 
            text: JSON.stringify({
              status: "vulnerabilities_found",
              directory,
              total: findings.length,
              summary,
              findings: findings.map(f => ({
                ...f,
                fixAvailable: !!f.fix
              }))
            }, null, 2)
          }]
        };
      } catch (e: any) {
        return {
          content: [{ type: "text", text: `Error during scan: ${e.message}` }],
          isError: true
        };
      }
    }
  );

  // SSL Certificate Scan
  server.tool(
    "ssl_certificate_scan",
    {
      target: z.string().describe("Hostname or URL to check SSL certificate"),
      port: z.number().optional().describe("Port number (default: 443)"),
      checkExpiry: z.boolean().optional().describe("Check certificate expiration (default: true)"),
      checkChain: z.boolean().optional().describe("Check certificate chain validity (default: true)"),
    },
    async ({ target, port = 443, checkExpiry = true, checkChain = true }) => {
      try {
        // Extract hostname from URL if provided
        let hostname = target;
        if (target.startsWith("http://") || target.startsWith("https://")) {
          const url = new URL(target);
          hostname = url.hostname;
          if (url.port) port = parseInt(url.port);
        }

        const results: {
          hostname: string;
          port: number;
          valid: boolean;
          issuer?: string;
          subject?: string;
          validFrom?: string;
          validTo?: string;
          daysUntilExpiry?: number;
          serialNumber?: string;
          fingerprint?: string;
          protocol?: string;
          cipher?: string;
          issues: string[];
          recommendations: string[];
        } = {
          hostname,
          port,
          valid: true,
          issues: [],
          recommendations: []
        };

        // Use openssl to check certificate
        const { stdout: certInfo, stderr: certErr } = await executeCommand(
          `echo | openssl s_client -servername ${hostname} -connect ${hostname}:${port} 2>/dev/null | openssl x509 -noout -dates -issuer -subject -serial -fingerprint`
        );

        if (certErr && certErr.includes("unable to connect")) {
          return {
            content: [{
              type: "text",
              text: JSON.stringify({
                error: `Unable to connect to ${hostname}:${port}`,
                hostname,
                port,
                valid: false,
                issues: ["Connection failed - host may be unreachable or not serving HTTPS"]
              }, null, 2)
            }],
            isError: true
          };
        }

        if (certInfo) {
          // Parse certificate info
          const lines = certInfo.split("\n");
          for (const line of lines) {
            if (line.startsWith("notBefore=")) {
              results.validFrom = line.replace("notBefore=", "").trim();
            } else if (line.startsWith("notAfter=")) {
              results.validTo = line.replace("notAfter=", "").trim();
            } else if (line.startsWith("issuer=")) {
              results.issuer = line.replace("issuer=", "").trim();
            } else if (line.startsWith("subject=")) {
              results.subject = line.replace("subject=", "").trim();
            } else if (line.startsWith("serial=")) {
              results.serialNumber = line.replace("serial=", "").trim();
            } else if (line.includes("Fingerprint=")) {
              results.fingerprint = line.split("=")[1]?.trim();
            }
          }

          // Check expiry
          if (checkExpiry && results.validTo) {
            const expiryDate = new Date(results.validTo);
            const now = new Date();
            const daysUntilExpiry = Math.floor((expiryDate.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
            results.daysUntilExpiry = daysUntilExpiry;

            if (daysUntilExpiry < 0) {
              results.valid = false;
              results.issues.push(`Certificate EXPIRED ${Math.abs(daysUntilExpiry)} days ago`);
            } else if (daysUntilExpiry < 7) {
              results.issues.push(`Certificate expires in ${daysUntilExpiry} days - URGENT renewal needed`);
              results.recommendations.push("Renew certificate immediately");
            } else if (daysUntilExpiry < 30) {
              results.issues.push(`Certificate expires in ${daysUntilExpiry} days`);
              results.recommendations.push("Plan certificate renewal soon");
            }
          }
        }

        // Check protocol and cipher
        const { stdout: protoInfo } = await executeCommand(
          `echo | openssl s_client -servername ${hostname} -connect ${hostname}:${port} 2>/dev/null | grep -E "Protocol|Cipher"`
        );

        if (protoInfo) {
          const protoMatch = protoInfo.match(/Protocol\s*:\s*(\S+)/);
          const cipherMatch = protoInfo.match(/Cipher\s*:\s*(\S+)/);
          
          if (protoMatch) results.protocol = protoMatch[1];
          if (cipherMatch) results.cipher = cipherMatch[1];

          // Check for weak protocols
          if (results.protocol && ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"].includes(results.protocol)) {
            results.issues.push(`Weak protocol in use: ${results.protocol}`);
            results.recommendations.push("Upgrade to TLSv1.2 or TLSv1.3");
          }
        }

        // Check certificate chain if requested
        if (checkChain) {
          const { stderr: chainErr } = await executeCommand(
            `echo | openssl s_client -servername ${hostname} -connect ${hostname}:${port} -verify_return_error 2>&1`
          );

          if (chainErr) {
            if (chainErr.includes("self signed certificate")) {
              results.issues.push("Self-signed certificate detected");
              results.recommendations.push("Use a certificate from a trusted CA");
            }
            if (chainErr.includes("unable to get local issuer certificate")) {
              results.issues.push("Certificate chain incomplete");
              results.recommendations.push("Configure server to send full certificate chain");
            }
            if (chainErr.includes("certificate has expired")) {
              results.valid = false;
              results.issues.push("Certificate in chain has expired");
            }
          }
        }

        // Check for common misconfigurations
        const { stdout: misconfigCheck } = await executeCommand(
          `curl -sI https://${hostname}:${port}/ 2>/dev/null | head -20`
        );

        if (misconfigCheck) {
          if (!misconfigCheck.toLowerCase().includes("strict-transport-security")) {
            results.recommendations.push("Add HSTS header for enhanced security");
          }
        }

        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              status: results.valid ? "valid" : "invalid",
              ...results,
              summary: results.issues.length === 0 
                ? `✅ SSL certificate for ${hostname} is valid and properly configured`
                : `⚠️ Found ${results.issues.length} issue(s) with SSL certificate for ${hostname}`
            }, null, 2)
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

  // RCE (Remote Code Execution) Vulnerability Scan
  server.tool(
    "rce_vulnerability_scan",
    {
      directory: z.string().describe("Directory to scan for RCE vulnerabilities"),
      language: z.enum(["all", "javascript", "typescript", "python", "java", "php", "ruby", "go"]).optional().describe("Language to focus on (default: all)"),
    },
    async ({ directory, language = "all" }) => {
      // RCE-specific patterns organized by attack vector
      const RCE_PATTERNS = {
        // Command Injection
        commandInjection: [
          { pattern: /child_process\s*\.\s*exec\s*\(/g, lang: ["javascript", "typescript"], severity: "CRITICAL", description: "child_process.exec() with potential user input" },
          { pattern: /child_process\s*\.\s*execSync\s*\(/g, lang: ["javascript", "typescript"], severity: "CRITICAL", description: "Synchronous command execution" },
          { pattern: /child_process\s*\.\s*spawn\s*\([^)]*shell\s*:\s*true/g, lang: ["javascript", "typescript"], severity: "HIGH", description: "spawn() with shell: true" },
          { pattern: /os\s*\.\s*system\s*\(/g, lang: ["python"], severity: "CRITICAL", description: "os.system() command execution" },
          { pattern: /os\s*\.\s*popen\s*\(/g, lang: ["python"], severity: "CRITICAL", description: "os.popen() command execution" },
          { pattern: /subprocess\s*\.\s*(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True/g, lang: ["python"], severity: "HIGH", description: "subprocess with shell=True" },
          { pattern: /Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/g, lang: ["java"], severity: "CRITICAL", description: "Runtime.exec() command execution" },
          { pattern: /ProcessBuilder/g, lang: ["java"], severity: "MEDIUM", description: "ProcessBuilder usage (check for user input)" },
          { pattern: /exec\s*\(\s*\$|system\s*\(\s*\$|passthru\s*\(\s*\$|shell_exec\s*\(/g, lang: ["php"], severity: "CRITICAL", description: "PHP command execution with variable" },
          { pattern: /`[^`]*\$[^`]*`/g, lang: ["php", "ruby"], severity: "HIGH", description: "Backtick command execution with variable" },
          { pattern: /exec\.\s*Command\s*\(/g, lang: ["go"], severity: "HIGH", description: "Go exec.Command() usage" },
        ],
        // Code Injection
        codeInjection: [
          { pattern: /eval\s*\(/g, lang: ["javascript", "typescript", "python", "php", "ruby"], severity: "CRITICAL", description: "eval() code execution" },
          { pattern: /new\s+Function\s*\(/g, lang: ["javascript", "typescript"], severity: "HIGH", description: "Function constructor for dynamic code" },
          { pattern: /vm\s*\.\s*runIn(?:ThisContext|NewContext|Context)\s*\(/g, lang: ["javascript", "typescript"], severity: "HIGH", description: "Node.js vm module code execution" },
          { pattern: /exec\s*\(\s*["'][^"']*\$|compile\s*\(\s*[^)]*,\s*["']exec["']/g, lang: ["python"], severity: "CRITICAL", description: "Python exec/compile with potential user input" },
          { pattern: /create_function\s*\(/g, lang: ["php"], severity: "CRITICAL", description: "PHP create_function() (deprecated, dangerous)" },
          { pattern: /preg_replace\s*\([^)]*\/[^)]*e/g, lang: ["php"], severity: "CRITICAL", description: "preg_replace with /e modifier (code execution)" },
          { pattern: /assert\s*\(/g, lang: ["php"], severity: "HIGH", description: "PHP assert() with potential code execution" },
        ],
        // Deserialization
        deserialization: [
          { pattern: /unserialize\s*\(/g, lang: ["php"], severity: "CRITICAL", description: "PHP unserialize() - object injection risk" },
          { pattern: /pickle\s*\.\s*loads?\s*\(/g, lang: ["python"], severity: "CRITICAL", description: "Python pickle deserialization" },
          { pattern: /yaml\s*\.\s*load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)/g, lang: ["python"], severity: "CRITICAL", description: "YAML unsafe load" },
          { pattern: /ObjectInputStream/g, lang: ["java"], severity: "HIGH", description: "Java deserialization" },
          { pattern: /XMLDecoder/g, lang: ["java"], severity: "CRITICAL", description: "Java XMLDecoder (known RCE vector)" },
          { pattern: /Marshal\s*\.\s*load/g, lang: ["ruby"], severity: "CRITICAL", description: "Ruby Marshal deserialization" },
          { pattern: /YAML\s*\.\s*load\s*\(/g, lang: ["ruby"], severity: "HIGH", description: "Ruby YAML.load (use safe_load)" },
        ],
        // Template Injection (SSTI)
        templateInjection: [
          { pattern: /render_template_string\s*\(/g, lang: ["python"], severity: "HIGH", description: "Flask render_template_string (SSTI risk)" },
          { pattern: /Jinja2\s*\.\s*Environment\s*\([^)]*autoescape\s*=\s*False/g, lang: ["python"], severity: "HIGH", description: "Jinja2 with autoescape disabled" },
          { pattern: /Template\s*\(\s*(?:req\.|request\.|params\.)/g, lang: ["javascript", "typescript", "python"], severity: "CRITICAL", description: "User input directly in template" },
          { pattern: /\.render\s*\(\s*(?:req\.|request\.)/g, lang: ["javascript", "typescript"], severity: "HIGH", description: "User-controlled template rendering" },
        ],
        // Path Traversal leading to RCE
        pathTraversal: [
          { pattern: /require\s*\(\s*(?:req\.|request\.|params\.)/g, lang: ["javascript", "typescript"], severity: "CRITICAL", description: "Dynamic require with user input" },
          { pattern: /import\s*\(\s*(?:req\.|request\.|params\.)/g, lang: ["javascript", "typescript"], severity: "CRITICAL", description: "Dynamic import with user input" },
          { pattern: /__import__\s*\(\s*(?:request\.|params\.)/g, lang: ["python"], severity: "CRITICAL", description: "Python dynamic import with user input" },
          { pattern: /include\s*\(\s*\$/g, lang: ["php"], severity: "CRITICAL", description: "PHP include with variable (LFI/RFI)" },
          { pattern: /require(?:_once)?\s*\(\s*\$/g, lang: ["php"], severity: "CRITICAL", description: "PHP require with variable (LFI/RFI)" },
          { pattern: /Class\s*\.\s*forName\s*\(/g, lang: ["java"], severity: "HIGH", description: "Java dynamic class loading" },
        ],
        // Expression Language Injection
        elInjection: [
          { pattern: /\$\{[^}]*(?:request|param|session)/gi, lang: ["java"], severity: "HIGH", description: "EL injection with request data" },
          { pattern: /SpEL|StandardEvaluationContext/g, lang: ["java"], severity: "MEDIUM", description: "Spring Expression Language usage" },
          { pattern: /OGNL|ValueStack/g, lang: ["java"], severity: "HIGH", description: "OGNL expression (Struts RCE vector)" },
        ],
      };

      const findings: Array<{
        file: string;
        line: number;
        severity: string;
        category: string;
        description: string;
        code: string;
        remediation: string;
      }> = [];

      const remediations: Record<string, string> = {
        "child_process.exec() with potential user input": "Use execFile() with arguments array and shell: false. Validate and sanitize all inputs.",
        "Synchronous command execution": "Use async execFile() with arguments array. Never concatenate user input into commands.",
        "spawn() with shell: true": "Set shell: false and pass arguments as array. Sanitize inputs if shell must be used.",
        "os.system() command execution": "Use subprocess.run() with arguments list and shell=False.",
        "os.popen() command execution": "Use subprocess.run() with arguments list and shell=False, capture_output=True.",
        "subprocess with shell=True": "Set shell=False and pass command as list: subprocess.run(['cmd', arg1, arg2]).",
        "Runtime.exec() command execution": "Use ProcessBuilder with arguments list. Validate inputs against whitelist.",
        "ProcessBuilder usage (check for user input)": "Ensure user input is validated against whitelist before use in ProcessBuilder.",
        "PHP command execution with variable": "Use escapeshellarg() and escapeshellcmd(). Consider if command execution is necessary.",
        "Backtick command execution with variable": "Use proper command execution functions with argument escaping.",
        "Go exec.Command() usage": "Pass arguments separately, not as concatenated string. Validate inputs.",
        "eval() code execution": "Remove eval(). Use JSON.parse() for data, or implement proper AST parsing.",
        "Function constructor for dynamic code": "Avoid dynamic code generation. Use predefined functions or switch statements.",
        "Node.js vm module code execution": "Use vm2 library with sandbox. Never run untrusted code.",
        "Python exec/compile with potential user input": "Never exec() user input. Use AST parsing or predefined handlers.",
        "PHP create_function() (deprecated, dangerous)": "Use anonymous functions (closures) instead: function() { }",
        "preg_replace with /e modifier (code execution)": "Use preg_replace_callback() instead of /e modifier.",
        "PHP assert() with potential code execution": "Disable assert() in production or use assert.exception = 1.",
        "PHP unserialize() - object injection risk": "Use JSON instead. If needed: unserialize($data, ['allowed_classes' => false])",
        "Python pickle deserialization": "Use JSON for untrusted data. If pickle needed, use hmac to verify signature first.",
        "YAML unsafe load": "Use yaml.safe_load() instead of yaml.load().",
        "Java deserialization": "Use JSON. If needed, implement ObjectInputFilter whitelist.",
        "Java XMLDecoder (known RCE vector)": "Do not use XMLDecoder for untrusted input. Use JSON or validated XML parsing.",
        "Ruby Marshal deserialization": "Use JSON for untrusted data.",
        "Ruby YAML.load (use safe_load)": "Use YAML.safe_load() instead.",
        "Flask render_template_string (SSTI risk)": "Use render_template() with file-based templates. Never render user input directly.",
        "Jinja2 with autoescape disabled": "Enable autoescape: Environment(autoescape=True).",
        "User input directly in template": "Never pass user input as template. Use proper templating with variables.",
        "User-controlled template rendering": "Use fixed templates and pass user data as variables only.",
        "Dynamic require with user input": "Use whitelist of allowed modules. Never require() user-provided paths.",
        "Dynamic import with user input": "Use whitelist of allowed modules. Validate paths strictly.",
        "Python dynamic import with user input": "Use whitelist of allowed modules.",
        "PHP include with variable (LFI/RFI)": "Use whitelist of allowed files. Set allow_url_include=Off.",
        "PHP require with variable (LFI/RFI)": "Use whitelist of allowed files. Validate paths.",
        "Java dynamic class loading": "Use whitelist of allowed classes.",
        "EL injection with request data": "Sanitize input before use in expressions. Disable EL injection vulnerable features.",
        "Spring Expression Language usage": "Use SimpleEvaluationContext instead of StandardEvaluationContext for untrusted input.",
        "OGNL expression (Struts RCE vector)": "Upgrade Struts. Use whitelisted expressions only.",
      };

      async function scanFile(file: string, fileExt: string) {
        const langMap: Record<string, string> = {
          ".js": "javascript",
          ".ts": "typescript",
          ".jsx": "javascript",
          ".tsx": "typescript",
          ".py": "python",
          ".java": "java",
          ".php": "php",
          ".rb": "ruby",
          ".go": "go",
        };

        const fileLang = langMap[fileExt];
        if (!fileLang) return;
        if (language !== "all" && fileLang !== language) return;

        try {
          const content = await fs.readFile(file, "utf-8");
          const lines = content.split("\n");

          lines.forEach((line, idx) => {
            for (const [category, patterns] of Object.entries(RCE_PATTERNS)) {
              for (const p of patterns) {
                if (p.lang.includes(fileLang) && p.pattern.test(line)) {
                  findings.push({
                    file,
                    line: idx + 1,
                    severity: p.severity,
                    category: category.replace(/([A-Z])/g, " $1").trim(),
                    description: p.description,
                    code: line.trim().substring(0, 100),
                    remediation: remediations[p.description] || "Review and secure this code pattern.",
                  });
                }
                // Reset regex lastIndex
                p.pattern.lastIndex = 0;
              }
            }
          });
        } catch (e) {
          // Skip unreadable files
        }
      }

      async function scanDirectory(dir: string) {
        try {
          const entries = await fs.readdir(dir, { withFileTypes: true });
          for (const entry of entries) {
            const fullPath = path.join(dir, entry.name);
            if (entry.isDirectory() && 
                !entry.name.startsWith(".") && 
                !["node_modules", "vendor", "dist", "build", "__pycache__", "venv", ".git"].includes(entry.name)) {
              await scanDirectory(fullPath);
            } else if (entry.isFile()) {
              const ext = path.extname(entry.name).toLowerCase();
              if ([".js", ".ts", ".jsx", ".tsx", ".py", ".java", ".php", ".rb", ".go"].includes(ext)) {
                await scanFile(fullPath, ext);
              }
            }
          }
        } catch (e) {
          // Skip inaccessible directories
        }
      }

      try {
        await scanDirectory(directory);

        if (findings.length === 0) {
          return {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "clean",
                message: `✅ No RCE vulnerabilities detected in ${directory}`,
                scannedFor: language === "all" ? "all languages" : language
              }, null, 2)
            }]
          };
        }

        // Group by severity
        const summary = {
          CRITICAL: findings.filter(f => f.severity === "CRITICAL").length,
          HIGH: findings.filter(f => f.severity === "HIGH").length,
          MEDIUM: findings.filter(f => f.severity === "MEDIUM").length,
        };

        // Group by category
        const byCategory: Record<string, number> = {};
        findings.forEach(f => {
          byCategory[f.category] = (byCategory[f.category] || 0) + 1;
        });

        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              status: "vulnerabilities_found",
              directory,
              language: language === "all" ? "all languages" : language,
              total: findings.length,
              summary,
              byCategory,
              findings: findings.sort((a, b) => {
                const order = ["CRITICAL", "HIGH", "MEDIUM"];
                return order.indexOf(a.severity) - order.indexOf(b.severity);
              }),
              generalRecommendations: [
                "Never execute commands with user-controlled input",
                "Use parameterized functions instead of string concatenation",
                "Implement input validation with strict whitelists",
                "Use safe deserialization methods (JSON instead of pickle/unserialize)",
                "Disable dangerous PHP functions: eval, exec, system, passthru",
                "Run applications with minimal privileges"
              ]
            }, null, 2)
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
