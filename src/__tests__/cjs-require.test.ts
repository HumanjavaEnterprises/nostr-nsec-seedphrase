import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// Issue #8: the package is "type": "module", so the CommonJS build needs its own
// package.json saying "commonjs", or Node parses dist/cjs as ESM and require() throws.
const root = resolve(__dirname, '../..');
const built = existsSync(resolve(root, 'dist/cjs/index.js'));

describe.skipIf(!built)('CommonJS build', () => {
  it('dist/cjs is marked as CommonJS', () => {
    expect(JSON.parse(readFileSync(resolve(root, 'dist/cjs/package.json'), 'utf8'))).toEqual({ type: 'commonjs' });
  });

  it('require() loads the package', () => {
    const out = execFileSync(process.execPath, ['-e', `console.log(typeof require(${JSON.stringify(root)}).generateKeyPairWithSeed)`], { encoding: 'utf8' });
    expect(out.trim()).toBe('function');
  });
});
