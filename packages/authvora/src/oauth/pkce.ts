import { createHash, randomBytes } from 'node:crypto'

export function randomSecret(): string {
  return randomBytes(32).toString('base64url')
}

export function pkceChallenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url')
}

export function createPkce(): { verifier: string; challenge: string } {
  const verifier = randomSecret()
  return { verifier, challenge: pkceChallenge(verifier) }
}
