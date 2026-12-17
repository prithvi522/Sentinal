import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('Login runs every hook before auth loading and role redirect guards', async () => {
  const source = await readFile(new URL('../src/pages/Login.jsx', import.meta.url), 'utf8');
  const hookCalls = [...source.matchAll(/\buse[A-Z][A-Za-z0-9_]*\s*\(/g)];
  const authGuard = source.indexOf('if (authLoading || dashboardPath)');

  assert.ok(hookCalls.length > 0, 'Login must continue using its authentication and UI hooks');
  assert.notEqual(authGuard, -1, 'Login must keep its auth loading/redirect guard');
  assert.ok(
    hookCalls.every((match) => match.index < authGuard),
    'No hook may be declared after the auth loading/redirect early return',
  );
  assert.ok(source.indexOf('window.addEventListener(\'mousemove\'') < authGuard,
    'The parallax effect must be registered before the auth guard');
});
