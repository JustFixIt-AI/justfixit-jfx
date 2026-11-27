/**
 * Real command executor for JFX packages.
 *
 * Executes platform commands via child_process.execFile().
 * Handles elevation (sudo) for commands that require it.
 * Respects timeouts. Captures stdout/stderr.
 */

import { execFile } from "node:child_process";
import type { CommandExecutor, CommandResult, PlatformCommand } from "./interpreter.js";

/**
 * Allowed executables for JFX package execution.
 * Any command not in this list is rejected.
 * This is the executor-level safety enforcement.
 */
const ALLOWED_EXECUTABLES = new Set([
  // Package managers
  "brew", "apt-get", "dnf", "yum", "choco", "winget",
  // Java/JVM
  "java", "javac",
  // System info
  "uname", "hostname", "whoami",
  // File operations (safe subset)
  "cp", "mv", "mkdir", "rm", "chmod",
  // Network (for downloads)
  "curl", "wget",
  // Windows equivalents
  "msiexec", "powershell",
  // Elevation
  "sudo",
  // JFX internal
  "noop",
]);

/**
 * Patterns that are NEVER allowed, even if the executable is whitelisted.
 * These catch destructive argument patterns.
 */
const DENIED_ARG_PATTERNS = [
  /rm\s+-rf\s+\//,        // rm -rf / (root wipe)
  />\s*\/dev\/sd/,         // write to raw disk
  /mkfs/,                  // format filesystem
  /dd\s+if=/,              // raw disk write
  /chmod\s+777\s+\//,     // world-writable root
  /curl.*\|\s*sh/,        // pipe to shell
  /wget.*\|\s*sh/,        // pipe to shell
];

/**
 * Creates a real command executor that runs system commands.
 * For elevated commands, prepends sudo (macOS/Linux).
 */
export function createRealExecutor(options?: {
  /** If true, print commands before executing (like set -x) */
  verbose?: boolean;
  /** If true, skip elevated commands instead of running sudo */
  skipElevated?: boolean;
}): CommandExecutor {
  const verbose = options?.verbose ?? false;
  const skipElevated = options?.skipElevated ?? false;

  return async (cmd: PlatformCommand, timeoutMs: number): Promise<CommandResult> => {
    // noop commands (LOG, VERIFY markers, IF/END_IF)
    if (cmd.executable === "noop") {
      return { exitCode: 0, stdout: "", stderr: "" };
    }

    // Handle elevation
    let executable = cmd.executable;
    let args = [...cmd.args];

    if (cmd.elevated) {
      if (skipElevated) {
        if (verbose) {
          console.log(`  [SKIP] sudo ${executable} ${args.join(" ")} (elevated, skipped)`);
        }
        return { exitCode: 0, stdout: "(skipped - elevated)", stderr: "" };
      }
      // Prepend sudo for elevated commands
      args = [executable, ...args];
      executable = "sudo";
    }

    // Command whitelist enforcement
    if (!ALLOWED_EXECUTABLES.has(executable)) {
      return {
        exitCode: 126,
        stdout: "",
        stderr: `Blocked: '${executable}' is not in the allowed executables list`,
      };
    }

    // Check for denied argument patterns
    const fullCommand = `${executable} ${args.join(" ")}`;
    for (const pattern of DENIED_ARG_PATTERNS) {
      if (pattern.test(fullCommand)) {
        return {
          exitCode: 126,
          stdout: "",
          stderr: `Blocked: command matches denied pattern`,
        };
      }
    }

    if (verbose) {
      console.log(`  [EXEC] ${executable} ${args.join(" ")}`);
    }

    return new Promise<CommandResult>((resolve) => {
      execFile(
        executable,
        args,
        {
          timeout: timeoutMs,
          maxBuffer: 1024 * 1024, // 1MB
          env: process.env,
        },
        (error, stdout, stderr) => {
          if (error) {
            // Timeout
            if (error.killed) {
              resolve({
                exitCode: 124,
                stdout: stdout?.toString() ?? "",
                stderr: `Command timed out after ${timeoutMs}ms`,
              });
              return;
            }
            resolve({
              exitCode: typeof error.code === "number" ? error.code : 1,
              stdout: stdout?.toString() ?? "",
              stderr: stderr?.toString() ?? error.message,
            });
            return;
          }
          resolve({
            exitCode: 0,
            stdout: stdout?.toString() ?? "",
            stderr: stderr?.toString() ?? "",
          });
        },
      );
    });
  };
}
