/**
 * Linux platform command translation.
 */

import type { JFXOperation } from "../parser.js";

export interface PlatformCommand {
  executable: string;
  args: string[];
  elevated?: boolean;
}

export function translateToLinux(op: JFXOperation): PlatformCommand {
  switch (op.type) {
    // ── Services ──
    case "RESTART_SERVICE":
      return {
        executable: "systemctl",
        args: ["restart", op.args[0]],
        elevated: true,
      };
    case "START_SERVICE":
      return {
        executable: "systemctl",
        args: ["start", op.args[0]],
        elevated: true,
      };
    case "STOP_SERVICE":
      return {
        executable: "systemctl",
        args: ["stop", op.args[0]],
        elevated: true,
      };
    case "ENABLE_SERVICE":
      return {
        executable: "systemctl",
        args: ["enable", op.args[0]],
        elevated: true,
      };
    case "DISABLE_SERVICE":
      return {
        executable: "systemctl",
        args: ["disable", op.args[0]],
        elevated: true,
      };

    // ── Process ──
    case "KILL_PROCESS":
      return { executable: "killall", args: [op.args[0]] };
    case "WAIT_FOR_PROCESS":
      return {
        executable: "bash",
        args: [
          "-c",
          `while ! pgrep -x "${op.args[0]}" > /dev/null; do sleep 1; done`,
        ],
      };

    // ── Files ──
    case "DELETE_FILE":
      return { executable: "rm", args: ["-f", op.args[0]] };
    case "COPY_FILE":
      return { executable: "cp", args: [op.args[0], op.args[1]] };
    case "MOVE_FILE":
      return { executable: "mv", args: [op.args[0], op.args[1]] };
    case "CREATE_DIRECTORY":
      return { executable: "mkdir", args: ["-p", op.args[0]] };
    case "SET_PERMISSIONS":
      return { executable: "chmod", args: [op.args[1], op.args[0]] };

    // ── Network ──
    case "FLUSH_DNS":
      return {
        executable: "systemd-resolve",
        args: ["--flush-caches"],
        elevated: true,
      };
    case "RESET_NETWORK_ADAPTER":
      return {
        executable: "ip",
        args: ["link", "set", op.args[0], "down"],
        elevated: true,
      };
    case "SET_DNS_SERVER":
      return {
        executable: "bash",
        args: [
          "-c",
          `echo "nameserver ${op.args[1]}" > /etc/resolv.conf`,
        ],
        elevated: true,
      };

    // ── Software ──
    case "INSTALL_PACKAGE":
      return {
        executable: "apt-get",
        args: ["install", "-y", op.args[0]],
        elevated: true,
      };
    case "UNINSTALL_PACKAGE":
      return {
        executable: "apt-get",
        args: ["remove", "-y", op.args[0]],
        elevated: true,
      };
    case "UPDATE_PACKAGE":
      return {
        executable: "apt-get",
        args: ["install", "--only-upgrade", "-y", op.args[0]],
        elevated: true,
      };
    case "REPAIR_PACKAGE":
      return {
        executable: "apt-get",
        args: ["install", "--reinstall", "-y", op.args[0]],
        elevated: true,
      };

    // ── Cache ──
    case "CLEAR_BROWSER_CACHE":
      return {
        executable: "rm",
        args: [
          "-rf",
          `~/.cache/${op.args[0]}`,
        ],
      };
    case "CLEAR_TEMP_FILES":
      return {
        executable: "rm",
        args: ["-rf", "/tmp/*"],
        elevated: true,
      };
    case "CLEAR_THUMBNAIL_CACHE":
      return {
        executable: "rm",
        args: ["-rf", "~/.cache/thumbnails"],
      };

    // ── System ──
    case "REBOOT":
      return {
        executable: "shutdown",
        args: ["-r", "now"],
        elevated: true,
      };
    case "RUN_SYSTEM_TOOL": {
      const [tool, ...toolArgs] = op.args;
      return { executable: tool, args: toolArgs, elevated: true };
    }

    // ── Diagnostics ──
    case "CHECK_SERVICE":
      return {
        executable: "systemctl",
        args: ["is-active", op.args[1]],
      };
    case "CHECK_PROCESS":
      return { executable: "pgrep", args: ["-x", op.args[1]] };
    case "CHECK_FILE":
      return { executable: "test", args: ["-f", op.args[1]] };
    case "CHECK_DISK":
      return { executable: "df", args: ["--block-size=G", op.args[1]] };
    case "CHECK_NETWORK":
      return { executable: "ping", args: ["-c", "1", op.args[1]] };
    case "CHECK_DNS":
      return { executable: "dig", args: ["+short", op.args[1]] };
    case "CHECK_PORT":
      return {
        executable: "ss",
        args: ["-tlnp", `sport = :${op.args[1]}`],
      };
    case "READ_FILE_CONTENT":
      return { executable: "cat", args: [op.args[0]] };
    case "LIST_INSTALLED_SOFTWARE":
      return { executable: "dpkg", args: ["-l"] };
    case "GET_OS_VERSION":
      return { executable: "cat", args: ["/etc/os-release"] };
    case "GET_SYSTEM_INFO":
      return { executable: "uname", args: ["-a"] };
    case "CHECK_REGISTRY":
    case "READ_REGISTRY":
      return { executable: "echo", args: ["Registry operations are Windows-only"] };

    // ── Flow ──
    case "WAIT":
      return { executable: "sleep", args: [op.args[0]] };
    case "LOG":
      return { executable: "echo", args: op.args };
    case "VERIFY":
    case "IF":
    case "END_IF":
      return { executable: "noop", args: [] };

    default:
      throw new Error(`No Linux translation for operation: ${op.type}`);
  }
}
