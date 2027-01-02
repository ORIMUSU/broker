// Test-only: the matrix driver's scratch directory, placed under GUARD_TEST_SOCK_DIR when that is set.
import { scratchDir as matrixScratch } from '../../tools/matrix-entrypoints.mjs';
export const scratchDir = () => matrixScratch(process.env.GUARD_TEST_SOCK_DIR || null);
