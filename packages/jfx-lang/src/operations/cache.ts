/**
 * Cache operations — CLEAR_BROWSER_CACHE, CLEAR_TEMP_FILES, CLEAR_THUMBNAIL_CACHE
 */

import type { OperationDefinition } from "./index.js";

export const cacheOperations: Record<string, OperationDefinition> = {
  CLEAR_BROWSER_CACHE: {
    name: "CLEAR_BROWSER_CACHE",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear the browser cache for a specified browser",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  CLEAR_TEMP_FILES: {
    name: "CLEAR_TEMP_FILES",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear system temporary files",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  CLEAR_THUMBNAIL_CACHE: {
    name: "CLEAR_THUMBNAIL_CACHE",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear the thumbnail cache",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
};
