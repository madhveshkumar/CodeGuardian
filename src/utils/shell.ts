import { exec } from "child_process";
import { promisify } from "util";

const execAsync = promisify(exec);

export async function executeCommand(command: string, cwd: string = process.cwd()): Promise<{ stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execAsync(command, { cwd });
    return { stdout, stderr };
  } catch (error: any) {
    // Even if it fails, we might want the stdout/stderr (e.g. linter errors often exit with 1)
    return {
      stdout: error.stdout || "",
      stderr: error.stderr || error.message || "Unknown error",
    };
  }
}

export async function runCommand(command: string, cwd: string = process.cwd()): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  try {
    const { stdout, stderr } = await execAsync(command, { cwd, maxBuffer: 10 * 1024 * 1024 });
    return { stdout, stderr, exitCode: 0 };
  } catch (error: any) {
    return {
      stdout: error.stdout || "",
      stderr: error.stderr || error.message || "Unknown error",
      exitCode: error.code || 1
    };
  }
}
