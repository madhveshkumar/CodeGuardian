import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { executeCommand } from "../utils/shell.js";

export function registerGitHubTools(server: McpServer) {
  // GitHub Pull Requests Tool
  server.tool(
    "github_pull_requests",
    {
      action: z.enum(["list", "get", "create", "review", "merge", "close"]).describe("Action to perform on pull requests"),
      owner: z.string().optional().describe("Repository owner (defaults to current repo)"),
      repo: z.string().optional().describe("Repository name (defaults to current repo)"),
      prNumber: z.number().optional().describe("PR number (required for get, review, merge, close)"),
      state: z.enum(["open", "closed", "all"]).optional().describe("PR state filter for list action"),
      title: z.string().optional().describe("PR title (for create action)"),
      body: z.string().optional().describe("PR body/description (for create action)"),
      baseBranch: z.string().optional().describe("Base branch (for create action, default: main)"),
      headBranch: z.string().optional().describe("Head branch (for create action)"),
      reviewAction: z.enum(["approve", "request-changes", "comment"]).optional().describe("Review action type"),
      reviewBody: z.string().optional().describe("Review comment body"),
    },
    async ({ action, owner, repo, prNumber, state, title, body, baseBranch, headBranch, reviewAction, reviewBody }) => {
      try {
        // Check if gh CLI is available
        const { stderr: ghCheck } = await executeCommand("which gh");
        if (!ghCheck && !await commandExists("gh")) {
          return {
            content: [{
              type: "text",
              text: JSON.stringify({
                error: "GitHub CLI (gh) not found",
                installation: {
                  macos: "brew install gh",
                  linux: "See https://github.com/cli/cli/blob/trunk/docs/install_linux.md",
                  windows: "winget install GitHub.cli"
                },
                setup: "After installation, run: gh auth login"
              }, null, 2)
            }],
            isError: true
          };
        }

        // Get repo info if not provided
        let repoSlug = "";
        if (owner && repo) {
          repoSlug = `${owner}/${repo}`;
        } else {
          // Try to get from current git repo
          const { stdout: remoteUrl } = await executeCommand("git remote get-url origin 2>/dev/null || echo ''");
          if (remoteUrl) {
            const match = remoteUrl.match(/github\.com[:/]([^/]+)\/([^/.]+)/);
            if (match) {
              repoSlug = `${match[1]}/${match[2]}`;
            }
          }
        }

        const repoFlag = repoSlug ? `-R ${repoSlug}` : "";

        switch (action) {
          case "list": {
            const stateFlag = state ? `--state ${state}` : "";
            const { stdout } = await executeCommand(`gh pr list ${repoFlag} ${stateFlag} --json number,title,author,state,createdAt,headRefName,baseRefName,isDraft,mergeable,reviewDecision --limit 50`);
            
            const prs = JSON.parse(stdout || "[]");
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  repository: repoSlug || "current",
                  filter: state || "open",
                  count: prs.length,
                  pullRequests: prs.map((pr: any) => ({
                    number: pr.number,
                    title: pr.title,
                    author: pr.author?.login,
                    state: pr.state,
                    isDraft: pr.isDraft,
                    branches: `${pr.headRefName} → ${pr.baseRefName}`,
                    mergeable: pr.mergeable,
                    reviewDecision: pr.reviewDecision,
                    createdAt: pr.createdAt
                  }))
                }, null, 2)
              }]
            };
          }

          case "get": {
            if (!prNumber) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: "prNumber is required for 'get' action" }, null, 2) }],
                isError: true
              };
            }
            
            const { stdout } = await executeCommand(`gh pr view ${prNumber} ${repoFlag} --json number,title,body,author,state,createdAt,headRefName,baseRefName,isDraft,mergeable,reviewDecision,additions,deletions,changedFiles,commits,comments,reviews,labels,milestone,assignees`);
            
            const pr = JSON.parse(stdout || "{}");
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  pullRequest: {
                    number: pr.number,
                    title: pr.title,
                    description: pr.body,
                    author: pr.author?.login,
                    state: pr.state,
                    isDraft: pr.isDraft,
                    branches: {
                      head: pr.headRefName,
                      base: pr.baseRefName
                    },
                    stats: {
                      additions: pr.additions,
                      deletions: pr.deletions,
                      changedFiles: pr.changedFiles,
                      commits: pr.commits?.length || 0
                    },
                    mergeable: pr.mergeable,
                    reviewDecision: pr.reviewDecision,
                    labels: pr.labels?.map((l: any) => l.name),
                    assignees: pr.assignees?.map((a: any) => a.login),
                    milestone: pr.milestone?.title,
                    reviews: pr.reviews?.map((r: any) => ({
                      author: r.author?.login,
                      state: r.state,
                      submittedAt: r.submittedAt
                    })),
                    createdAt: pr.createdAt
                  }
                }, null, 2)
              }]
            };
          }

          case "create": {
            if (!title || !headBranch) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: "title and headBranch are required for 'create' action" }, null, 2) }],
                isError: true
              };
            }
            
            const base = baseBranch || "main";
            const bodyFlag = body ? `--body "${body.replace(/"/g, '\\"')}"` : "";
            
            const { stdout, stderr } = await executeCommand(`gh pr create ${repoFlag} --title "${title.replace(/"/g, '\\"')}" --base ${base} --head ${headBranch} ${bodyFlag}`);
            
            if (stderr && stderr.includes("error")) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: stderr }, null, 2) }],
                isError: true
              };
            }
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  success: true,
                  message: "Pull request created successfully",
                  url: stdout?.trim(),
                  details: {
                    title,
                    head: headBranch,
                    base
                  }
                }, null, 2)
              }]
            };
          }

          case "review": {
            if (!prNumber || !reviewAction) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: "prNumber and reviewAction are required for 'review' action" }, null, 2) }],
                isError: true
              };
            }
            
            let reviewFlag = "";
            switch (reviewAction) {
              case "approve":
                reviewFlag = "--approve";
                break;
              case "request-changes":
                reviewFlag = "--request-changes";
                break;
              case "comment":
                reviewFlag = "--comment";
                break;
            }
            
            const bodyOpt = reviewBody ? `--body "${reviewBody.replace(/"/g, '\\"')}"` : "";
            
            const { stdout, stderr } = await executeCommand(`gh pr review ${prNumber} ${repoFlag} ${reviewFlag} ${bodyOpt}`);
            
            if (stderr && stderr.includes("error")) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: stderr }, null, 2) }],
                isError: true
              };
            }
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  success: true,
                  message: `Review submitted: ${reviewAction}`,
                  prNumber,
                  reviewType: reviewAction
                }, null, 2)
              }]
            };
          }

          case "merge": {
            if (!prNumber) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: "prNumber is required for 'merge' action" }, null, 2) }],
                isError: true
              };
            }
            
            const { stdout, stderr } = await executeCommand(`gh pr merge ${prNumber} ${repoFlag} --merge`);
            
            if (stderr && stderr.includes("error")) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: stderr }, null, 2) }],
                isError: true
              };
            }
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  success: true,
                  message: `PR #${prNumber} merged successfully`,
                  output: stdout?.trim()
                }, null, 2)
              }]
            };
          }

          case "close": {
            if (!prNumber) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: "prNumber is required for 'close' action" }, null, 2) }],
                isError: true
              };
            }
            
            const { stdout, stderr } = await executeCommand(`gh pr close ${prNumber} ${repoFlag}`);
            
            if (stderr && stderr.includes("error")) {
              return {
                content: [{ type: "text", text: JSON.stringify({ error: stderr }, null, 2) }],
                isError: true
              };
            }
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({
                  success: true,
                  message: `PR #${prNumber} closed`,
                  output: stdout?.trim()
                }, null, 2)
              }]
            };
          }

          default:
            return {
              content: [{ type: "text", text: JSON.stringify({ error: `Unknown action: ${action}` }, null, 2) }],
              isError: true
            };
        }
      } catch (e: any) {
        return {
          content: [{ type: "text", text: JSON.stringify({ error: e.message }, null, 2) }],
          isError: true
        };
      }
    }
  );
}

async function commandExists(cmd: string): Promise<boolean> {
  try {
    const { stdout } = await executeCommand(`which ${cmd}`);
    return !!stdout?.trim();
  } catch {
    return false;
  }
}
