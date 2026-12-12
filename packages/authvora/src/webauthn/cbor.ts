export type Cbor = number | string | Uint8Array | Cbor[] | Map<Cbor, Cbor>

function writeHead(parts: number[], major: number, value: number): void {
  if (value < 24) {
    parts.push((major << 5) | value)
    return
  }
  if (value < 256) {
    parts.push((major << 5) | 24, value)
    return
  }
  if (value < 65536) {
    parts.push((major << 5) | 25, (value >> 8) & 0xff, value & 0xff)
    return
  }
  parts.push((major << 5) | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff)
}

function writeValue(parts: number[], value: Cbor): void {
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('cbor')
    if (value >= 0) writeHead(parts, 0, value)
    else writeHead(parts, 1, -1 - value)
    return
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8')
    writeHead(parts, 3, bytes.length)
    for (const byte of bytes) parts.push(byte)
    return
  }
  if (value instanceof Uint8Array) {
    writeHead(parts, 2, value.length)
    for (const byte of value) parts.push(byte)
    return
  }
  if (Array.isArray(value)) {
    writeHead(parts, 4, value.length)
    for (const item of value) writeValue(parts, item)
    return
  }
  writeHead(parts, 5, value.size)
  for (const [key, item] of value) {
    writeValue(parts, key)
    writeValue(parts, item)
  }
}

export function cborEncode(value: Cbor): Uint8Array {
  const parts: number[] = []
  writeValue(parts, value)
  return Uint8Array.from(parts)
}

function readLength(data: Uint8Array, offset: number, info: number): { length: number; offset: number } {
  if (info < 24) return { length: info, offset }
  if (info === 24) {
    const length = data[offset]
    if (length === undefined) throw new Error('cbor')
    return { length, offset: offset + 1 }
  }
  if (info === 25) {
    if (offset + 1 >= data.length) throw new Error('cbor')
    return { length: (data[offset]! << 8) | data[offset + 1]!, offset: offset + 2 }
  }
  if (info === 26) {
    if (offset + 3 >= data.length) throw new Error('cbor')
    return {
      length: (data[offset]! * 0x1000000) + (data[offset + 1]! << 16) + (data[offset + 2]! << 8) + data[offset + 3]!,
      offset: offset + 4,
    }
  }
  throw new Error('cbor')
}

export function cborRead(data: Uint8Array, start = 0): { value: Cbor; offset: number } {
  if (start >= data.length) throw new Error('cbor')
  const initial = data[start]!
  const major = initial >> 5
  const info = initial & 31
  const offset0 = start + 1
  if (major === 0 || major === 1) {
    const read = readLength(data, offset0, info)
    const value = major === 0 ? read.length : -1 - read.length
    return { value, offset: read.offset }
  }
  if (major === 2 || major === 3) {
    const read = readLength(data, offset0, info)
    const end = read.offset + read.length
    if (end > data.length) throw new Error('cbor')
    const bytes = data.subarray(read.offset, end)
    if (major === 2) return { value: bytes, offset: end }
    return { value: Buffer.from(bytes).toString('utf8'), offset: end }
  }
  if (major === 4) {
    const read = readLength(data, offset0, info)
    const items: Cbor[] = []
    let cursor = read.offset
    for (let index = 0; index < read.length; index += 1) {
      const next = cborRead(data, cursor)
      items.push(next.value)
      cursor = next.offset
    }
    return { value: items, offset: cursor }
  }
  if (major === 5) {
    const read = readLength(data, offset0, info)
    const map = new Map<Cbor, Cbor>()
    let cursor = read.offset
    for (let index = 0; index < read.length; index += 1) {
      const key = cborRead(data, cursor)
      const item = cborRead(data, key.offset)
      map.set(key.value, item.value)
      cursor = item.offset
    }
    return { value: map, offset: cursor }
  }
  throw new Error('cbor')
}

export function cborDecode(data: Uint8Array): Cbor {
  return cborRead(data, 0).value
}

export function mapGet(map: Map<Cbor, Cbor>, key: Cbor): Cbor | undefined {
  for (const [candidate, value] of map) {
    if (candidate === key) return value
    if (typeof candidate === 'string' && typeof key === 'string' && candidate === key) return value
  }
  return undefined
}

export function encodeCoseEs256(x: Uint8Array, y: Uint8Array): Uint8Array {
  return cborEncode(
    new Map<Cbor, Cbor>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, x],
      [-3, y],
    ]),
  )
}

export function encodeNoneAttestation(authData: Uint8Array): Uint8Array {
  return cborEncode(
    new Map<Cbor, Cbor>([
      ['fmt', 'none'],
      ['attStmt', new Map<Cbor, Cbor>()],
      ['authData', authData],
    ]),
  )
}
