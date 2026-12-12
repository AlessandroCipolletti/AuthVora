import { AuthvoraError } from '../errors.js'
import type { PayvoraAuthenticateInput, PayvoraAuthenticateResult } from './types.js'

/**
 * Pure mapping for a host Payvora `authenticate` callback.
 * AuthVora does not import Payvora and does not call it.
 * `isOwner` is the tenant owner or the founder. `isAdmin` is the platform admin flag.
 */
export function toPayvoraAuthenticate(input: PayvoraAuthenticateInput): PayvoraAuthenticateResult {
  const tenantId = typeof input?.tenantId === 'string' ? input.tenantId.trim() : ''
  if (!tenantId) throw new AuthvoraError('INVALID_INPUT', 'tenantId is required.')
  if (!input.user || typeof input.user !== 'object') throw new AuthvoraError('INVALID_INPUT', 'User is required.')
  const isOwner = input.role === 'owner' || input.isFounder === true
  return {
    accountId: tenantId,
    isOwner,
    isAdmin: input.user.isAdmin === true,
  }
}
