#!/usr/bin/env node
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyMcpRecipe } from '../lib/verify-mcp-recipe.mjs';
import { reportRecipeError } from '../lib/common.mjs';

// Temporary directory: ORIMUSU_RECIPE_TMP -> TMPDIR -> $HOME/.cache/orimusu-recipe-tmp -> short fallbacks.
// A too-long directory prints one GUARD_DIR_TOO_LONG line and exits 1 (no Node stack trace).
try {
  process.exitCode = await verifyMcpRecipe({ recipeDir: dirname(fileURLToPath(import.meta.url)), variant: 'claude', clientLabel: '01 Claude Desktop' });
} catch (e) {
  reportRecipeError(e);
}
