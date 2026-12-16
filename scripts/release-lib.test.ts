import assert from 'node:assert/strict'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  ReleaseError,
  VERSION_FILES,
  bumpVersion,
  createTempNpmrc,
  distTagFor,
  parseEnvFile,
  resolveNpmToken,
  resolveTargetVersion,
  rewriteChangelog,
  rewriteVersionFile,
  scrubSecrets,
  setPackageVersion,
  stripSecretEnv,
  verifyPackFiles,
} from './release-lib.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

test('bumpVersion follows semver for stable, beta, and release candidate bumps', () => {
  assert.equal(bumpVersion('0.1.0', 'patch'), '0.1.1')
  assert.equal(bumpVersion('0.1.4', 'minor'), '0.2.0')
  assert.equal(bumpVersion('0.9.2', 'major'), '1.0.0')
  assert.equal(bumpVersion('0.1.0', 'prerelease'), '0.1.1-beta.0')
  assert.equal(bumpVersion('0.1.1-beta.0', 'prerelease'), '0.1.1-beta.1')
  assert.equal(bumpVersion('0.1.1-beta.3', 'patch'), '0.1.1')
  assert.equal(bumpVersion('0.2.0-beta.1', 'minor'), '0.2.0')
  assert.equal(bumpVersion('0.2.1-beta.1', 'minor'), '0.3.0')
  assert.equal(bumpVersion('1.0.0-beta.1', 'major'), '1.0.0')
  assert.equal(bumpVersion('0.1.1-rc.2', 'prerelease'), '0.1.1-beta.0')
  assert.equal(bumpVersion('0.1.0', 'rc'), '0.1.1-rc.0')
  assert.equal(bumpVersion('0.1.1-rc.0', 'rc'), '0.1.1-rc.1')
  assert.equal(bumpVersion('0.1.1-beta.2', 'rc'), '0.1.1-rc.0')
  assert.equal(bumpVersion('0.1.1-rc.3', 'patch'), '0.1.1')
  assert.equal(bumpVersion('1.0.0-rc.2', 'major'), '1.0.0')
  assert.equal(bumpVersion('0.0.0', 'rc'), '0.0.1-rc.0')
})

test('explicit versions must parse and not go backwards', () => {
  assert.equal(resolveTargetVersion('0.1.0', '0.1.0'), '0.1.0')
  assert.equal(resolveTargetVersion('0.1.0', '0.2.0-beta.0'), '0.2.0-beta.0')
  assert.equal(resolveTargetVersion('0.1.0', '0.2.0-rc.0'), '0.2.0-rc.0')
  assert.equal(resolveTargetVersion('0.0.0', '1.0.0-rc.1'), '1.0.0-rc.1')
  assert.equal(resolveTargetVersion('0.1.1-beta.0', '0.1.1-rc.0'), '0.1.1-rc.0')
  assert.throws(() => resolveTargetVersion('0.2.0', '0.1.0'), ReleaseError)
  assert.throws(() => resolveTargetVersion('0.1.1-rc.0', '0.1.1-beta.0'), ReleaseError)
  assert.throws(() => resolveTargetVersion('0.1.0', 'next'), ReleaseError)
  assert.throws(() => resolveTargetVersion('0.1.0', '0.2.0-alpha.0'), ReleaseError)
})

test('betas and release candidates publish under the next tag', () => {
  assert.equal(distTagFor('0.1.1-beta.0'), 'next')
  assert.equal(distTagFor('0.1.1-rc.0'), 'next')
  assert.equal(distTagFor('1.0.0-rc.1'), 'next')
  assert.equal(distTagFor('0.1.1'), 'latest')
})

test('setPackageVersion changes only the version line', () => {
  const text = '{\n  "name": "authvora",\n  "version": "0.0.0",\n  "x": 1\n}\n'
  assert.equal(setPackageVersion(text, '1.0.0-rc.1'), '{\n  "name": "authvora",\n  "version": "1.0.0-rc.1",\n  "x": 1\n}\n')
})

test('rewriteVersionFile updates each published version site', () => {
  assert.equal(
    rewriteVersionFile('packages/authvora/src/version.ts', "export const AUTHVORA_VERSION = '0.0.0'\n", '1.0.0-rc.1'),
    "export const AUTHVORA_VERSION = '1.0.0-rc.1'\n",
  )
  assert.equal(
    rewriteVersionFile('packages/authvora/package.json', '{\n  "version": "0.0.0"\n}\n', '1.0.0'),
    '{\n  "version": "1.0.0"\n}\n',
  )
  assert.equal(
    rewriteVersionFile('authvora.integration.json', '{\n  "package_version": "0.0.0"\n}\n', '1.0.0-rc.1'),
    '{\n  "package_version": "1.0.0-rc.1"\n}\n',
  )
  assert.throws(() => rewriteVersionFile('README.md', 'version', '0.2.0'), ReleaseError)
})

test('every version file in the repo has exactly one site the release can rewrite', () => {
  for (const relativePath of VERSION_FILES) {
    const text = readFileSync(join(root, relativePath), 'utf8')
    const rewritten = rewriteVersionFile(relativePath, text, '9.9.9-rc.1')
    assert.match(rewritten, /9\.9\.9-rc\.1/, relativePath)
    assert.equal(rewritten.split('9.9.9-rc.1').length, 2, relativePath)
  }
})

test('rewriteChangelog moves Unreleased entries under the new version', () => {
  const text = '# Changelog\n\n## Unreleased\n\n- New thing\n\n## 0.1.0 - 2026-01-01\n\n- Old\n'
  const result = rewriteChangelog(text, '0.1.1', '2026-02-03')
  assert.equal(result.changed, true)
  assert.equal(result.text, '# Changelog\n\n## Unreleased\n\n## 0.1.1 - 2026-02-03\n\n- New thing\n\n## 0.1.0 - 2026-01-01\n\n- Old\n')
})

test('rewriteChangelog dates an undated top entry for the first release', () => {
  const text = '# Changelog\n\n## 0.1.0\n\n- First\n'
  const result = rewriteChangelog(text, '0.1.0', '2026-11-26')
  assert.equal(result.text, '# Changelog\n\n## Unreleased\n\n## 0.1.0 - 2026-11-26\n\n- First\n')
})

test('rewriteChangelog fails clearly when the rewrite is not safe', () => {
  assert.throws(() => rewriteChangelog('# Changelog\n\n## 0.1.0\n\n- First\n', '0.1.1', '2026-11-26'), /pnpm release 0\.1\.0/)
  assert.throws(() => rewriteChangelog('# Changelog\n\n## Unreleased\n\n## 0.1.0 - 2026-01-01\n', '0.1.1', 'd'), /empty/)
  assert.throws(() => rewriteChangelog('# Changelog\n\n## 0.1.0 - 2026-01-01\n\n- x\n', '0.1.1', 'd'), /no "## Unreleased"/)
  assert.throws(() => rewriteChangelog('# Changelog\n\n## Unreleased\n\n- a\n\n## 0.1.1 - 2026-01-01\n', '0.1.1', 'd'), /already has an entry/)
})

test('rewriteChangelog leaves the file alone for a beta or release candidate', () => {
  const text = '# Changelog\n\n## Unreleased\n\n- a\n'
  for (const version of ['0.1.1-beta.0', '1.0.0-rc.1']) {
    const result = rewriteChangelog(text, version, '2026-11-26')
    assert.equal(result.changed, false)
    assert.equal(result.text, text)
  }
})

test('scrubSecrets removes known secrets and npm token shapes', () => {
  const token = 'npm_abcdefghijklmnop1234567890'
  const out = scrubSecrets(
    `auth failed for ${token}\n//registry.npmjs.org/:_authToken=${token}\nnpm publish --otp 123456\nuser-secret-value`,
    [token, '123456', 'user-secret-value'],
  )
  assert.equal(out.includes(token), false)
  assert.equal(out.includes('123456'), false)
  assert.equal(out.includes('user-secret-value'), false)
  assert.match(out, /_authToken=\[REDACTED\]/)
  assert.match(scrubSecrets('npm_ZZZZZZZZZZZZZZZZZZZZ', []), /\[REDACTED\]/)
})

test('parseEnvFile and resolveNpmToken read the env first, then the file', () => {
  const file = '# comment\nexport NPM_TOKEN="npm_fromfile"\nOTHER=1\n'
  assert.deepEqual(parseEnvFile(file), { NPM_TOKEN: 'npm_fromfile', OTHER: '1' })
  assert.deepEqual(resolveNpmToken({ NPM_TOKEN: 'npm_env' }, file), { token: 'npm_env', source: 'env' })
  assert.deepEqual(resolveNpmToken({}, file), { token: 'npm_fromfile', source: 'file' })
  assert.deepEqual(resolveNpmToken({}, 'NPM_TOKEN=\n'), { token: undefined, source: 'none' })
  assert.throws(() => resolveNpmToken({ NPM_TOKEN: 'a b' }, undefined), ReleaseError)
})

test('temp npmrc is private and removed by cleanup', () => {
  const rc = createTempNpmrc('npm_secretsecretsecret', tmpdir())
  assert.ok(existsSync(rc.path))
  assert.equal(statSync(rc.path).mode & 0o777, 0o600)
  assert.match(readFileSync(rc.path, 'utf8'), /:_authToken=npm_secretsecretsecret/)
  rc.cleanup()
  assert.equal(existsSync(rc.path), false)
  assert.equal(existsSync(rc.dir), false)
  rc.cleanup()
  const anon = createTempNpmrc(undefined, tmpdir())
  assert.equal(readFileSync(anon.path, 'utf8').includes('_authToken'), false)
  anon.cleanup()
})

test('verifyPackFiles requires the shipped files and rejects tests and sources', () => {
  const good = [
    'LICENSE',
    'README.md',
    'package.json',
    'capabilities.json',
    'authvora.integration.json',
    'llms.txt',
    'bin/authvora.js',
    'dist/version.js',
    'dist/version.d.ts',
    'dist/server/index.js',
    'dist/server/index.d.ts',
    'dist/http/index.js',
    'dist/http/index.d.ts',
    'dist/types/index.js',
    'dist/types/index.d.ts',
    'dist/testing/index.js',
    'dist/testing/index.d.ts',
    'dist/manifest/index.js',
    'dist/manifest/index.d.ts',
    'dist/mcp/index.js',
    'dist/mcp/index.d.ts',
    'dist/cli/main.js',
    'schemas/webhook-body.schema.json',
  ]
  assert.deepEqual(verifyPackFiles(good), [])
  assert.deepEqual(verifyPackFiles(good.filter((file) => file !== 'LICENSE')), ['missing LICENSE'])
  const bad = verifyPackFiles([
    ...good,
    'src/server/index.ts',
    'test/identity.test.js',
    'dist/server/x.test.js',
    'dist/server/y.ts',
    'NOTES.md',
  ])
  assert.ok(bad.some((problem) => problem.includes('NOTES.md')))
  assert.ok(bad.some((problem) => problem.includes('src/server/index.ts')))
  assert.ok(bad.some((problem) => problem.includes('test/identity.test.js')))
  assert.ok(bad.some((problem) => problem.includes('dist/server/x.test.js')))
  assert.ok(bad.some((problem) => problem.includes('dist/server/y.ts')))
})

test('stripSecretEnv drops npm credentials and keeps the rest', () => {
  const env = stripSecretEnv({
    NPM_TOKEN: 'npm_secret',
    NPM_OTP: '123456',
    NODE_AUTH_TOKEN: 'x',
    PATH: '/usr/bin',
  })
  assert.deepEqual(env, { PATH: '/usr/bin' })
})
