/**
 * Windows platform command translation.
 *
 * Translates JFX operations into Windows-native commands.
 * NEVER passes raw strings — only constructs commands from validated inputs.
 */

import type { JFXOperation } from "../parser.js";

export interface PlatformCommand {
  executable: string;
  args: string[];
  /** Optional: run as administrator. */
  elevated?: boolean;
}

export function translateToWindows(op: JFXOperation): PlatformCommand {
  switch (op.type) {
    // ── Services ──
    case "RESTART_SERVICE":
      return {
        executable: "sc.exe",
        args: ["stop", op.args[0]],
        elevated: true,
      };
    case "START_SERVICE":
      return {
        executable: "sc.exe",
        args: ["start", op.args[0]],
        elevated: true,
      };
    case "STOP_SERVICE":
      return {
        executable: "sc.exe",
        args: ["stop", op.args[0]],
        elevated: true,
      };
    case "ENABLE_SERVICE":
      return {
        executable: "sc.exe",
        args: ["config", op.args[0], "start=auto"],
        elevated: true,
      };
    case "DISABLE_SERVICE":
      return {
        executable: "sc.exe",
        args: ["config", op.args[0], "start=disabled"],
        elevated: true,
      };

    // ── Process ──
    case "KILL_PROCESS":
      return {
        executable: "taskkill.exe",
        args: ["/F", "/IM", op.args[0]],
        elevated: true,
      };
    case "WAIT_FOR_PROCESS":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          `Wait-Process -Name "${op.args[0]}" -Timeout ${op.args[1] ?? "60"}`,
        ],
      };

    // ── Files ──
    case "DELETE_FILE":
      return { executable: "cmd.exe", args: ["/c", "del", "/F", op.args[0]] };
    case "COPY_FILE":
      return {
        executable: "cmd.exe",
        args: ["/c", "copy", "/Y", op.args[0], op.args[1]],
      };
    case "MOVE_FILE":
      return {
        executable: "cmd.exe",
        args: ["/c", "move", "/Y", op.args[0], op.args[1]],
      };
    case "CREATE_DIRECTORY":
      return { executable: "cmd.exe", args: ["/c", "mkdir", op.args[0]] };
    case "SET_PERMISSIONS":
      return {
        executable: "icacls.exe",
        args: [op.args[0], "/grant", op.args[1]],
        elevated: true,
      };

    // ── Registry ──
    case "SET_REGISTRY":
      return {
        executable: "reg.exe",
        args: ["add", op.args[0], "/v", op.args[1], "/d", op.args[2], "/f"],
        elevated: true,
      };
    case "DELETE_REGISTRY":
      return {
        executable: "reg.exe",
        args: ["delete", op.args[0], "/f"],
        elevated: true,
      };
    case "CHECK_REGISTRY":
      return {
        executable: "reg.exe",
        args: ["query", op.args[1]],
      };
    case "READ_REGISTRY":
      return {
        executable: "reg.exe",
        args: ["query", op.args[0]],
      };

    // ── Network ──
    case "FLUSH_DNS":
      return {
        executable: "ipconfig.exe",
        args: ["/flushdns"],
        elevated: true,
      };
    case "RESET_NETWORK_ADAPTER":
      return {
        executable: "netsh.exe",
        args: [
          "interface",
          "set",
          "interface",
          `"${op.args[0]}"`,
          "disable",
        ],
        elevated: true,
      };
    case "SET_DNS_SERVER":
      return {
        executable: "netsh.exe",
        args: [
          "interface",
          "ip",
          "set",
          "dns",
          `"${op.args[0]}"`,
          "static",
          op.args[1],
        ],
        elevated: true,
      };

    // ── Software ──
    case "INSTALL_PACKAGE":
      return {
        executable: "winget.exe",
        args: ["install", "--id", op.args[0], "--silent", "--accept-package-agreements"],
        elevated: true,
      };
    case "UNINSTALL_PACKAGE":
      return {
        executable: "winget.exe",
        args: ["uninstall", "--id", op.args[0], "--silent"],
        elevated: true,
      };
    case "UPDATE_PACKAGE":
      return {
        executable: "winget.exe",
        args: ["upgrade", "--id", op.args[0], "--silent", "--accept-package-agreements"],
        elevated: true,
      };
    case "REPAIR_PACKAGE":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          `Get-Package "${op.args[0]}" | ForEach-Object { & $_.Meta.Attributes["UninstallString"] /repair }`,
        ],
        elevated: true,
      };

    // ── Cache ──
    case "CLEAR_BROWSER_CACHE":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          `Remove-Item -Path "$env:LOCALAPPDATA\\${op.args[0]}\\User Data\\Default\\Cache\\*" -Recurse -Force`,
        ],
      };
    case "CLEAR_TEMP_FILES":
      return {
        executable: "cmd.exe",
        args: ["/c", "del", "/q/f/s", "%TEMP%\\*"],
      };
    case "CLEAR_THUMBNAIL_CACHE":
      return {
        executable: "cmd.exe",
        args: [
          "/c",
          "del",
          "/f/s/q",
          "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db",
        ],
      };

    // ── System ──
    case "REBOOT":
      return {
        executable: "shutdown.exe",
        args: ["/r", "/t", "0"],
        elevated: true,
      };
    case "RUN_SYSTEM_TOOL": {
      const [tool, ...toolArgs] = op.args;
      return {
        executable: `${tool}.exe`,
        args: toolArgs,
        elevated: true,
      };
    }

    // ── Diagnostics ──
    case "CHECK_SERVICE":
      return {
        executable: "sc.exe",
        args: ["query", op.args[1]],
      };
    case "CHECK_PROCESS":
      return {
        executable: "tasklist.exe",
        args: ["/FI", `"IMAGENAME eq ${op.args[1]}"`],
      };
    case "CHECK_FILE":
      return {
        executable: "cmd.exe",
        args: ["/c", "if", "exist", op.args[1], "echo", "EXISTS"],
      };
    case "CHECK_DISK":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          `Get-PSDrive ${op.args[1]} | Select-Object Free`,
        ],
      };
    case "CHECK_NETWORK":
      return {
        executable: "ping.exe",
        args: ["-n", "1", op.args[1]],
      };
    case "CHECK_DNS":
      return {
        executable: "nslookup.exe",
        args: [op.args[1]],
      };
    case "CHECK_PORT":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          `Test-NetConnection -Port ${op.args[1]} -InformationLevel Quiet`,
        ],
      };
    case "READ_FILE_CONTENT":
      return {
        executable: "cmd.exe",
        args: ["/c", "type", op.args[0]],
      };
    case "LIST_INSTALLED_SOFTWARE":
      return {
        executable: "powershell.exe",
        args: ["-Command", "Get-Package | Select-Object Name,Version"],
      };
    case "GET_OS_VERSION":
      return {
        executable: "powershell.exe",
        args: [
          "-Command",
          "[System.Environment]::OSVersion.VersionString",
        ],
      };
    case "GET_SYSTEM_INFO":
      return {
        executable: "systeminfo.exe",
        args: [],
      };

    // ── Flow ──
    case "WAIT":
      return {
        executable: "powershell.exe",
        args: ["-Command", `Start-Sleep -Seconds ${op.args[0]}`],
      };
    case "LOG":
      return {
        executable: "cmd.exe",
        args: ["/c", "echo", ...op.args],
      };
    case "VERIFY":
    case "IF":
    case "END_IF":
      // Flow control is handled by the interpreter, not by platform commands
      return { executable: "noop", args: [] };

    default:
      throw new Error(`No Windows translation for operation: ${op.type}`);
  }
}
