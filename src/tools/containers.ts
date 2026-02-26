import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "fs";
import * as path from "path";
import { runCommand } from "../utils/shell.js";

// Dockerfile security patterns with fix suggestions
const DOCKERFILE_PATTERNS = [
  {
    pattern: /^FROM\s+\S+:latest/im,
    severity: "high" as const,
    message: "Using 'latest' tag is not recommended for reproducible builds",
    remediation: "Pin to a specific version tag (e.g., FROM node:18.19.0-alpine)",
    fix: {
      original: "FROM node:latest",
      replacement: "FROM node:20.11.0-alpine",
      description: "Pin to a specific version and use alpine for smaller image"
    }
  },
  {
    pattern: /^USER\s+root/im,
    severity: "high" as const,
    message: "Container runs as root user",
    remediation: "Create and use a non-root user: RUN useradd -r appuser && USER appuser",
    fix: {
      original: "USER root",
      replacement: `# Create non-root user
RUN addgroup -g 1001 -S appgroup && \\
    adduser -u 1001 -S appuser -G appgroup

USER appuser`,
      description: "Create and switch to a non-root user"
    }
  },
  {
    pattern: /^ADD\s+https?:\/\//im,
    severity: "medium" as const,
    message: "Using ADD with URLs can be insecure",
    remediation: "Use COPY with verified local files, or use curl/wget with checksum verification",
    fix: {
      original: "ADD https://example.com/file.tar.gz /app/",
      replacement: `# Download with checksum verification
RUN curl -fsSL https://example.com/file.tar.gz -o /tmp/file.tar.gz && \\
    echo "expected_sha256_hash  /tmp/file.tar.gz" | sha256sum -c - && \\
    tar -xzf /tmp/file.tar.gz -C /app/ && \\
    rm /tmp/file.tar.gz`,
      description: "Use curl with checksum verification instead of ADD"
    }
  },
  {
    pattern: /COPY\s+\.\s+\./,
    severity: "medium" as const,
    message: "Copying entire context may include sensitive files",
    remediation: "Use specific paths and ensure .dockerignore excludes sensitive files",
    fix: {
      original: "COPY . .",
      replacement: `# Copy only necessary files
COPY package*.json ./
COPY src/ ./src/
COPY public/ ./public/

# Also create .dockerignore with:
# .git
# .env*
# node_modules
# *.log
# .DS_Store`,
      description: "Copy specific files and create .dockerignore"
    }
  },
  {
    pattern: /ENV\s+\w*(PASSWORD|SECRET|KEY|TOKEN)\w*\s*=/i,
    severity: "high" as const,
    message: "Hardcoded secret in ENV instruction",
    remediation: "Use build arguments with --build-arg or runtime secrets",
    fix: {
      original: 'ENV DATABASE_PASSWORD=secret123',
      replacement: `# Use ARG for build-time (not persisted in image)
ARG DATABASE_PASSWORD
# Or use runtime environment variables
# docker run -e DATABASE_PASSWORD=secret myimage

# For Kubernetes, use secrets:
# env:
#   - name: DATABASE_PASSWORD
#     valueFrom:
#       secretKeyRef:
#         name: db-secret
#         key: password`,
      description: "Use build args or runtime environment variables for secrets"
    }
  },
  {
    pattern: /apt-get\s+install(?!.*--no-install-recommends)/,
    severity: "low" as const,
    message: "apt-get install without --no-install-recommends",
    remediation: "Add --no-install-recommends to reduce image size and attack surface",
    fix: {
      original: "RUN apt-get update && apt-get install -y curl",
      replacement: "RUN apt-get update && apt-get install -y --no-install-recommends curl",
      description: "Add --no-install-recommends flag"
    }
  },
  {
    pattern: /apt-get\s+(?!.*&&\s*rm\s+-rf)/,
    severity: "low" as const,
    message: "apt-get without cleanup may leave cache",
    remediation: "Add && rm -rf /var/lib/apt/lists/* after apt-get install",
    fix: {
      original: "RUN apt-get update && apt-get install -y curl",
      replacement: `RUN apt-get update && \\
    apt-get install -y --no-install-recommends curl && \\
    rm -rf /var/lib/apt/lists/*`,
      description: "Clean apt cache after installation"
    }
  },
  {
    pattern: /^EXPOSE\s+22\b/im,
    severity: "high" as const,
    message: "Exposing SSH port in container",
    remediation: "SSH is rarely needed in containers. Use docker exec or orchestration tools instead",
    fix: {
      original: "EXPOSE 22",
      replacement: `# Remove SSH exposure - use docker exec instead
# docker exec -it container_name /bin/sh
# Or use kubectl exec for Kubernetes`,
      description: "Remove SSH port; use docker exec or kubectl exec"
    }
  },
  {
    pattern: /--privileged/,
    severity: "high" as const,
    message: "Privileged mode detected",
    remediation: "Avoid privileged mode. Use specific capabilities if needed: --cap-add",
    fix: {
      original: "docker run --privileged myimage",
      replacement: `# Use specific capabilities instead
docker run --cap-add=NET_ADMIN myimage

# Or in docker-compose:
cap_add:
  - NET_ADMIN
cap_drop:
  - ALL`,
      description: "Use specific capabilities instead of privileged mode"
    }
  },
  {
    pattern: /curl\s+[^|]*\|\s*sh/,
    severity: "high" as const,
    message: "Piping curl to shell is dangerous",
    remediation: "Download script first, verify checksum, then execute",
    fix: {
      original: "RUN curl -fsSL https://example.com/install.sh | sh",
      replacement: `RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh && \\
    echo "expected_sha256_hash  /tmp/install.sh" | sha256sum -c - && \\
    sh /tmp/install.sh && \\
    rm /tmp/install.sh`,
      description: "Download, verify checksum, then execute"
    }
  },
  {
    pattern: /^FROM\s+\S+\s+AS\s+\S+[\s\S]*^FROM\s+\S+(?!\s+AS)/im,
    severity: "info" as const,
    message: "Multi-stage build detected - ensure build stage secrets don't leak",
    remediation: "Verify that sensitive files from build stages are not copied to final image",
    fix: {
      original: "COPY --from=builder /app /app",
      replacement: `# Only copy necessary artifacts, not secrets
COPY --from=builder /app/dist /app/dist
COPY --from=builder /app/node_modules /app/node_modules
# DO NOT copy: .env, .git, credentials`,
      description: "Copy only necessary artifacts from build stage"
    }
  }
];

export function registerContainerTools(server: McpServer) {
  // Scan Docker image for vulnerabilities
  server.tool(
    "scan_container_image",
    {
      image: z.string().describe("Docker image to scan (e.g., 'nginx:latest' or 'myapp:1.0')"),
      severity: z.enum(["critical", "high", "medium", "low"]).optional().describe("Minimum severity to report")
    },
    async ({ image, severity = "medium" }) => {
      // Try trivy first (most comprehensive)
      let result = await runCommand(`trivy image --severity ${severity.toUpperCase()},HIGH,CRITICAL --format json ${image}`);
      
      if (result.exitCode === 0) {
        try {
          const trivyOutput = JSON.parse(result.stdout);
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "trivy",
                image,
                results: trivyOutput
              }, null, 2)
            }]
          };
        } catch {
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "trivy",
                image,
                rawOutput: result.stdout
              }, null, 2)
            }]
          };
        }
      }

      // Try grype as fallback
      result = await runCommand(`grype ${image} -o json`);
      
      if (result.exitCode === 0) {
        try {
          const grypeOutput = JSON.parse(result.stdout);
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "grype",
                image,
                results: grypeOutput
              }, null, 2)
            }]
          };
        } catch {
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "grype",
                image,
                rawOutput: result.stdout
              }, null, 2)
            }]
          };
        }
      }

      // Try docker scout
      result = await runCommand(`docker scout cves ${image} --format json`);
      
      if (result.exitCode === 0) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              tool: "docker-scout",
              image,
              results: result.stdout
            }, null, 2)
          }]
        };
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            error: "No container scanning tool found",
            recommendations: [
              "Install trivy: brew install trivy (macOS) or see https://trivy.dev",
              "Install grype: brew install grype (macOS) or see https://github.com/anchore/grype",
              "Or use Docker Scout: docker scout cves <image>"
            ]
          }, null, 2)
        }]
      };
    }
  );

  // Analyze Dockerfile for security issues
  server.tool(
    "analyze_dockerfile",
    {
      dockerfilePath: z.string().describe("Path to Dockerfile"),
      checkBestPractices: z.boolean().optional().describe("Include best practice checks (default: true)")
    },
    async ({ dockerfilePath, checkBestPractices = true }) => {
      if (!fs.existsSync(dockerfilePath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Dockerfile not found: ${dockerfilePath}` }, null, 2)
          }]
        };
      }

      const content = fs.readFileSync(dockerfilePath, "utf-8");
      const lines = content.split("\n");
      const findings: Array<{
        line: number;
        severity: string;
        message: string;
        remediation: string;
        code: string;
        fix?: {
          original: string;
          replacement: string;
          description: string;
        };
      }> = [];

      // Check against patterns
      for (const patternDef of DOCKERFILE_PATTERNS) {
        if (!checkBestPractices && patternDef.severity === "info") {
          continue;
        }

        const match = content.match(patternDef.pattern);
        if (match) {
          // Find line number
          let lineNum = 1;
          for (let i = 0; i < lines.length; i++) {
            if (patternDef.pattern.test(lines[i])) {
              lineNum = i + 1;
              break;
            }
          }

          findings.push({
            line: lineNum,
            severity: patternDef.severity,
            message: patternDef.message,
            remediation: patternDef.remediation,
            code: lines[lineNum - 1]?.trim() || "",
            fix: patternDef.fix || undefined
          });
        }
      }

      // Additional checks with fix suggestions
      if (!content.includes("USER ") || /USER\s+root/i.test(content)) {
        const hasNonRootUser = /USER\s+(?!root)\S+/i.test(content);
        if (!hasNonRootUser) {
          findings.push({
            line: 0,
            severity: "high",
            message: "No non-root USER instruction found",
            remediation: "Add a non-root user: RUN useradd -r -u 1001 appuser && USER appuser",
            code: "",
            fix: {
              original: "# No USER instruction",
              replacement: `# Add before ENTRYPOINT/CMD:
RUN addgroup -g 1001 -S appgroup && \\
    adduser -u 1001 -S appuser -G appgroup
USER appuser`,
              description: "Add non-root user before ENTRYPOINT/CMD"
            }
          });
        }
      }

      // Check for HEALTHCHECK
      if (!content.includes("HEALTHCHECK")) {
        findings.push({
          line: 0,
          severity: "low",
          message: "No HEALTHCHECK instruction",
          remediation: "Add HEALTHCHECK for container orchestration: HEALTHCHECK CMD curl -f http://localhost/ || exit 1",
          code: "",
          fix: {
            original: "# No HEALTHCHECK",
            replacement: `HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \\
  CMD curl -f http://localhost:8080/health || exit 1`,
            description: "Add HEALTHCHECK instruction for container orchestration"
          }
        });
      }

      // Group by severity
      const bySeverity = {
        high: findings.filter(f => f.severity === "high"),
        medium: findings.filter(f => f.severity === "medium"),
        low: findings.filter(f => f.severity === "low"),
        info: findings.filter(f => f.severity === "info")
      };

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            file: dockerfilePath,
            summary: {
              total: findings.length,
              high: bySeverity.high.length,
              medium: bySeverity.medium.length,
              low: bySeverity.low.length,
              info: bySeverity.info.length
            },
            findings
          }, null, 2)
        }]
      };
    }
  );

  // Scan docker-compose for security issues
  server.tool(
    "analyze_docker_compose",
    {
      composePath: z.string().describe("Path to docker-compose.yml")
    },
    async ({ composePath }) => {
      if (!fs.existsSync(composePath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `File not found: ${composePath}` }, null, 2)
          }]
        };
      }

      const content = fs.readFileSync(composePath, "utf-8");
      const findings: Array<{
        severity: string;
        message: string;
        remediation: string;
      }> = [];

      // Check for privileged mode
      if (/privileged:\s*true/i.test(content)) {
        findings.push({
          severity: "high",
          message: "Service running in privileged mode",
          remediation: "Remove privileged: true unless absolutely necessary"
        });
      }

      // Check for host network mode
      if (/network_mode:\s*["']?host["']?/i.test(content)) {
        findings.push({
          severity: "medium",
          message: "Service using host network mode",
          remediation: "Use bridge network with explicit port mappings instead"
        });
      }

      // Check for sensitive environment variables
      if (/environment:[\s\S]*?(PASSWORD|SECRET|KEY|TOKEN)\s*[:=]/i.test(content)) {
        findings.push({
          severity: "high",
          message: "Sensitive data in environment variables",
          remediation: "Use Docker secrets or external secret management"
        });
      }

      // Check for host path volumes
      if (/volumes:[\s\S]*?\/(?:etc|var|root|home)/i.test(content)) {
        findings.push({
          severity: "medium",
          message: "Mounting sensitive host paths",
          remediation: "Limit host mounts to application-specific directories"
        });
      }

      // Check for missing resource limits
      if (!/(?:mem_limit|memory|cpus|cpu_shares)/i.test(content)) {
        findings.push({
          severity: "low",
          message: "No resource limits defined",
          remediation: "Add deploy.resources.limits for memory and CPU"
        });
      }

      // Check for missing restart policy
      if (!/restart:/i.test(content)) {
        findings.push({
          severity: "info",
          message: "No restart policy defined",
          remediation: "Add restart: unless-stopped or appropriate policy"
        });
      }

      // Check for version 2 (outdated)
      if (/^version:\s*["']?2/m.test(content)) {
        findings.push({
          severity: "low",
          message: "Using outdated compose file version",
          remediation: "Upgrade to version 3.x for better features and security"
        });
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            file: composePath,
            summary: {
              total: findings.length,
              high: findings.filter(f => f.severity === "high").length,
              medium: findings.filter(f => f.severity === "medium").length,
              low: findings.filter(f => f.severity === "low").length
            },
            findings
          }, null, 2)
        }]
      };
    }
  );

  // List running containers and their security status
  server.tool(
    "list_container_security",
    {},
    async () => {
      const result = await runCommand("docker ps --format '{{json .}}'");
      
      if (result.exitCode !== 0) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              error: "Failed to list containers. Is Docker running?",
              details: result.stderr
            }, null, 2)
          }]
        };
      }

      const containers = result.stdout.trim().split("\n").filter(Boolean).map(line => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      }).filter(Boolean);

      const analysis = await Promise.all(containers.map(async (container: { ID: string; Image: string; Names: string; Ports: string; Status: string }) => {
        // Get container inspect for security details
        const inspectResult = await runCommand(`docker inspect ${container.ID}`);
        let securityInfo = {
          privileged: false,
          readOnlyRoot: false,
          noNewPrivileges: false,
          user: "unknown",
          capAdd: [] as string[],
          capDrop: [] as string[]
        };

        if (inspectResult.exitCode === 0) {
          try {
            const inspect = JSON.parse(inspectResult.stdout)[0];
            securityInfo = {
              privileged: inspect.HostConfig?.Privileged || false,
              readOnlyRoot: inspect.HostConfig?.ReadonlyRootfs || false,
              noNewPrivileges: inspect.HostConfig?.SecurityOpt?.includes("no-new-privileges") || false,
              user: inspect.Config?.User || "root",
              capAdd: inspect.HostConfig?.CapAdd || [],
              capDrop: inspect.HostConfig?.CapDrop || []
            };
          } catch {
            // Use defaults
          }
        }

        const issues: string[] = [];
        if (securityInfo.privileged) issues.push("Running in privileged mode");
        if (securityInfo.user === "root" || securityInfo.user === "") issues.push("Running as root");
        if (!securityInfo.readOnlyRoot) issues.push("Writable root filesystem");
        if (!securityInfo.noNewPrivileges) issues.push("Can gain new privileges");

        return {
          id: container.ID,
          name: container.Names,
          image: container.Image,
          status: container.Status,
          ports: container.Ports,
          security: securityInfo,
          issues,
          riskLevel: issues.length >= 3 ? "high" : issues.length >= 1 ? "medium" : "low"
        };
      }));

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            containerCount: analysis.length,
            highRisk: analysis.filter((c: { riskLevel: string }) => c.riskLevel === "high").length,
            mediumRisk: analysis.filter((c: { riskLevel: string }) => c.riskLevel === "medium").length,
            containers: analysis
          }, null, 2)
        }]
      };
    }
  );
}
