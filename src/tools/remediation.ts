import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

// Remediation knowledge base for common vulnerabilities
const REMEDIATION_DB: Record<string, {
  description: string;
  fix: string;
  example?: string;
  references: string[];
}> = {
  "sql-injection": {
    description: "SQL Injection allows attackers to manipulate database queries",
    fix: "Use parameterized queries or prepared statements instead of string concatenation",
    example: `// BAD
const query = "SELECT * FROM users WHERE id = " + userId;

// GOOD
const query = "SELECT * FROM users WHERE id = ?";
db.query(query, [userId]);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/89.html"
    ]
  },
  "xss": {
    description: "Cross-Site Scripting allows attackers to inject malicious scripts",
    fix: "Sanitize and encode all user input before rendering. Use Content Security Policy headers.",
    example: `// BAD
element.innerHTML = userInput;

// GOOD
element.textContent = userInput;
// Or use a sanitization library like DOMPurify
element.innerHTML = DOMPurify.sanitize(userInput);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/79.html"
    ]
  },
  "command-injection": {
    description: "Command Injection allows attackers to execute arbitrary system commands",
    fix: "Avoid shell commands with user input. Use libraries that don't invoke shells, or strictly validate input.",
    example: `// BAD
exec("ls " + userInput);

// GOOD
execFile("ls", [sanitizedPath], { shell: false });
// Or use built-in fs methods
fs.readdirSync(sanitizedPath);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/78.html"
    ]
  },
  "ssrf": {
    description: "Server-Side Request Forgery allows attackers to make requests from your server",
    fix: "Validate and whitelist allowed URLs/domains. Block internal IP ranges and metadata endpoints.",
    example: `// BAD
const response = await fetch(userProvidedUrl);

// GOOD
const allowedDomains = ['api.trusted.com', 'cdn.trusted.com'];
const url = new URL(userProvidedUrl);
if (!allowedDomains.includes(url.hostname)) {
  throw new Error('Domain not allowed');
}
const response = await fetch(url);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/918.html"
    ]
  },
  "path-traversal": {
    description: "Path Traversal allows attackers to access files outside intended directories",
    fix: "Validate file paths, use path.resolve() and ensure the result is within allowed directories.",
    example: `// BAD
const filePath = '/uploads/' + userInput;
fs.readFileSync(filePath);

// GOOD
const basePath = path.resolve('/uploads');
const filePath = path.resolve(basePath, userInput);
if (!filePath.startsWith(basePath)) {
  throw new Error('Invalid path');
}
fs.readFileSync(filePath);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Attack_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/22.html"
    ]
  },
  "hardcoded-secret": {
    description: "Hardcoded secrets can be extracted from source code or binaries",
    fix: "Use environment variables, secret managers (AWS Secrets Manager, HashiCorp Vault), or encrypted config files.",
    example: `// BAD
const apiKey = "sk-1234567890abcdef";

// GOOD
const apiKey = process.env.API_KEY;
// Or use a secret manager
const apiKey = await secretManager.getSecret('api-key');`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/798.html"
    ]
  },
  "weak-crypto": {
    description: "Weak cryptographic algorithms can be broken by attackers",
    fix: "Use modern algorithms: SHA-256/SHA-3 for hashing, AES-256-GCM for encryption, bcrypt/argon2 for passwords.",
    example: `// BAD
const hash = crypto.createHash('md5').update(data).digest('hex');

// GOOD
const hash = crypto.createHash('sha256').update(data).digest('hex');
// For passwords
const hash = await bcrypt.hash(password, 12);`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/327.html"
    ]
  },
  "csrf": {
    description: "Cross-Site Request Forgery tricks users into performing unintended actions",
    fix: "Implement CSRF tokens, use SameSite cookie attribute, verify Origin/Referer headers.",
    example: `// Server-side: Generate and validate CSRF token
app.use(csrf());
app.get('/form', (req, res) => {
  res.render('form', { csrfToken: req.csrfToken() });
});

// Client-side: Include token in forms
<input type="hidden" name="_csrf" value="{{csrfToken}}">`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/352.html"
    ]
  },
  "insecure-deserialization": {
    description: "Insecure deserialization can lead to remote code execution",
    fix: "Avoid deserializing untrusted data. Use safe serialization formats like JSON. Implement integrity checks.",
    example: `// BAD (Python)
data = pickle.loads(user_input)

// GOOD (Python)
import json
data = json.loads(user_input)
# If pickle is needed, use hmac verification
if hmac.compare_digest(signature, expected_signature):
    data = pickle.loads(verified_data)`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/502.html"
    ]
  },
  "open-redirect": {
    description: "Open Redirect can be used for phishing attacks",
    fix: "Validate redirect URLs against a whitelist. Use relative URLs when possible.",
    example: `// BAD
res.redirect(req.query.returnUrl);

// GOOD
const allowedUrls = ['/dashboard', '/profile', '/settings'];
const returnUrl = req.query.returnUrl;
if (allowedUrls.includes(returnUrl)) {
  res.redirect(returnUrl);
} else {
  res.redirect('/dashboard');
}`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/601.html"
    ]
  },
  "broken-auth": {
    description: "Broken authentication allows unauthorized access to user accounts",
    fix: "Implement MFA, use secure session management, enforce strong passwords, implement account lockout.",
    example: `// Implement rate limiting and account lockout
const loginAttempts = await getLoginAttempts(username);
if (loginAttempts >= 5) {
  throw new Error('Account locked. Try again in 15 minutes.');
}

// Use secure session configuration
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'strict' }
}));`,
    references: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/287.html"
    ]
  }
};

export function registerRemediationTools(server: McpServer) {
  // AI-Powered Remediation Tool
  server.tool(
    "get_remediation",
    {
      vulnerabilityType: z.string().describe("Type of vulnerability (e.g., sql-injection, xss, csrf, ssrf, command-injection, path-traversal, hardcoded-secret, weak-crypto, insecure-deserialization, open-redirect, broken-auth)"),
      codeSnippet: z.string().optional().describe("Optional code snippet showing the vulnerable code"),
      language: z.enum(["javascript", "typescript", "python", "go", "java", "rust"]).optional().describe("Programming language for language-specific advice")
    },
    async ({ vulnerabilityType, codeSnippet, language }) => {
      const vulnKey = vulnerabilityType.toLowerCase().replace(/[_\s]/g, '-');
      const remediation = REMEDIATION_DB[vulnKey];

      if (!remediation) {
        const availableTypes = Object.keys(REMEDIATION_DB).join(", ");
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              error: `Unknown vulnerability type: ${vulnerabilityType}`,
              availableTypes,
              suggestion: "Try one of the available vulnerability types listed above"
            }, null, 2)
          }]
        };
      }

      const result: Record<string, unknown> = {
        vulnerabilityType: vulnKey,
        description: remediation.description,
        remediation: remediation.fix,
        example: remediation.example,
        references: remediation.references
      };

      // Add language-specific advice if provided
      if (language) {
        result.languageSpecificAdvice = getLanguageSpecificAdvice(vulnKey, language);
      }

      // Analyze provided code snippet if available
      if (codeSnippet) {
        result.codeAnalysis = analyzeCodeSnippet(codeSnippet, vulnKey);
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify(result, null, 2)
        }]
      };
    }
  );

  // Bulk remediation for multiple vulnerabilities
  server.tool(
    "get_bulk_remediation",
    {
      vulnerabilities: z.array(z.object({
        type: z.string(),
        file: z.string().optional(),
        line: z.number().optional()
      })).describe("Array of vulnerabilities to get remediation for")
    },
    async ({ vulnerabilities }) => {
      const results = vulnerabilities.map(vuln => {
        const vulnKey = vuln.type.toLowerCase().replace(/[_\s]/g, '-');
        const remediation = REMEDIATION_DB[vulnKey];
        
        return {
          vulnerability: vuln,
          remediation: remediation ? {
            description: remediation.description,
            fix: remediation.fix,
            references: remediation.references
          } : {
            error: `No remediation found for: ${vuln.type}`
          }
        };
      });

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            totalVulnerabilities: vulnerabilities.length,
            remediations: results
          }, null, 2)
        }]
      };
    }
  );
}

function getLanguageSpecificAdvice(vulnType: string, language: string): string {
  const advice: Record<string, Record<string, string>> = {
    "sql-injection": {
      javascript: "Use parameterized queries with libraries like 'pg', 'mysql2', or ORMs like Prisma/Sequelize",
      typescript: "Use TypeORM, Prisma, or Drizzle with type-safe queries",
      python: "Use SQLAlchemy ORM or parameterized queries with psycopg2/MySQLdb",
      go: "Use database/sql with Query/Exec and placeholder parameters",
      java: "Use PreparedStatement or JPA/Hibernate with named parameters",
      rust: "Use sqlx or diesel with compile-time checked queries"
    },
    "xss": {
      javascript: "Use DOMPurify for sanitization, textContent instead of innerHTML",
      typescript: "Use React's JSX (auto-escapes), or DOMPurify for raw HTML",
      python: "Use markupsafe.escape() or template engines with auto-escaping (Jinja2)",
      go: "Use html/template package which auto-escapes by default",
      java: "Use OWASP Java Encoder or Thymeleaf with th:text",
      rust: "Use askama or tera templates with auto-escaping"
    },
    "hardcoded-secret": {
      javascript: "Use dotenv for env vars, or AWS SDK for Secrets Manager",
      typescript: "Use dotenv with type definitions, or @aws-sdk/client-secrets-manager",
      python: "Use python-dotenv or boto3 for AWS Secrets Manager",
      go: "Use os.Getenv() or github.com/aws/aws-sdk-go-v2/service/secretsmanager",
      java: "Use Spring Cloud Config or AWS Secrets Manager SDK",
      rust: "Use dotenvy crate or aws-sdk-secretsmanager"
    }
  };

  return advice[vulnType]?.[language] || `Follow ${language} security best practices for ${vulnType}`;
}

function analyzeCodeSnippet(code: string, vulnType: string): Record<string, unknown> {
  const analysis: Record<string, unknown> = {
    provided: true,
    suggestions: [] as string[]
  };

  // Basic pattern detection for common issues
  const patterns: Record<string, RegExp[]> = {
    "sql-injection": [/\+\s*['"]?\w+['"]?\s*\+/, /\$\{.*\}/],
    "xss": [/innerHTML\s*=/, /document\.write/, /dangerouslySetInnerHTML/],
    "command-injection": [/exec\(/, /spawn\(.*shell:\s*true/, /system\(/],
    "hardcoded-secret": [/['"]sk[-_]/, /password\s*=\s*['"]/, /api[_-]?key\s*=\s*['"]/i]
  };

  const relevantPatterns = patterns[vulnType] || [];
  const detectedPatterns: string[] = [];

  for (const pattern of relevantPatterns) {
    if (pattern.test(code)) {
      detectedPatterns.push(pattern.source);
    }
  }

  if (detectedPatterns.length > 0) {
    analysis.detectedPatterns = detectedPatterns;
    analysis.suggestions = [
      "The provided code appears to contain the vulnerability pattern",
      "Review the example fix provided in the remediation",
      "Consider using the suggested secure alternatives"
    ];
  } else {
    analysis.suggestions = [
      "No obvious vulnerability patterns detected in snippet",
      "Manual review recommended for edge cases"
    ];
  }

  return analysis;
}
