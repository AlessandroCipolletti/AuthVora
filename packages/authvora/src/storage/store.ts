import type { SqlDriver } from './driver.js'

export class AuthvoraStore {
  constructor(
    readonly db: SqlDriver,
    private readonly clock: () => Date,
  ) {}

  iso(): string {
    return this.clock().toISOString()
  }

  close(): Promise<void> {
    return this.db.close()
  }
}
