import { openJwt, signPayload, type JwtSigner } from '../identity/jwt.js'

export const MCP_ACCESS_TYP = 'authvora_mcp_access'
export const MCP_ACCESS_TTL_SECONDS = 15 * 60
export const MCP_REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60
export const MCP_CODE_TTL_SECONDS = 10 * 60

const CLAIM_KEYS = new Set(['typ', 'sub', 'cid', 'scope', 'iat', 'exp', 'jti'])

export interface McpAccessClaims {
  sub: string
  cid: string
  scope: string
  iat: number
  exp: number
  jti: string
}

export function signMcpAccess(input: { sub: string; cid: string; scope: string; iat: number; jti: string }, signer: JwtSigner): string {
  return signPayload({
    typ: MCP_ACCESS_TYP,
    sub: input.sub,
    cid: input.cid,
    scope: input.scope,
    iat: input.iat,
    exp: input.iat + MCP_ACCESS_TTL_SECONDS,
    jti: input.jti,
  }, signer)
}

export function readMcpAccess(token: string, signer: JwtSigner, now: Date): McpAccessClaims | null {
  const opened = openJwt(token, signer)
  if (!opened.ok) return null
  const body = opened.body
  for (const key of Object.keys(body)) {
    if (!CLAIM_KEYS.has(key)) return null
  }
  if (body.typ !== MCP_ACCESS_TYP) return null
  if (typeof body.sub !== 'string' || body.sub.length === 0 || typeof body.cid !== 'string' || body.cid.length === 0) return null
  if (typeof body.scope !== 'string' || typeof body.jti !== 'string' || body.jti.length === 0) return null
  if (typeof body.iat !== 'number' || typeof body.exp !== 'number') return null
  if (body.exp <= Math.floor(now.getTime() / 1000)) return null
  return { sub: body.sub, cid: body.cid, scope: body.scope, iat: body.iat, exp: body.exp, jti: body.jti }
}
