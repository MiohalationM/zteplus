// Browser-local wallpaper storage & Canvas compression (zero router storage).
// Loaded dynamically only when a wallpaper is enabled or edited.

export const WALLPAPER_MAX_INPUT_BYTES = 6 * 1024 * 1024
export const WALLPAPER_MAX_PIXELS = 16_000_000
export const WALLPAPER_MAX_EDGE = 1600
export const WALLPAPER_MAX_OUTPUT_BYTES = 256 * 1024

const ALLOWED_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp'])
const DB_NAME = 'zteplus-appearance'
const STORE_NAME = 'assets'
const WALLPAPER_KEY = 'wallpaper'

let volatileDataUrl: string | null = null
let preferVolatile = false

export interface PreparedWallpaper {
  blob: Blob
  dataUrl: string
  width: number
  height: number
  bytes: number
  persisted: boolean
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'))
      return
    }
    const req = indexedDB.open(DB_NAME, 1)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME)
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error || new Error('IndexedDB open failed'))
  })
}

async function idbPut(blob: Blob): Promise<boolean> {
  try {
    const db = await openDB()
    return await new Promise<boolean>((resolve) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).put(blob, WALLPAPER_KEY)
      tx.oncomplete = () => {
        db.close()
        resolve(true)
      }
      tx.onerror = () => {
        db.close()
        resolve(false)
      }
      tx.onabort = () => {
        db.close()
        resolve(false)
      }
    })
  } catch {
    return false
  }
}

async function idbGet(): Promise<Blob | null> {
  try {
    const db = await openDB()
    return await new Promise<Blob | null>((resolve) => {
      const tx = db.transaction(STORE_NAME, 'readonly')
      const req = tx.objectStore(STORE_NAME).get(WALLPAPER_KEY)
      req.onsuccess = () => {
        db.close()
        resolve(req.result instanceof Blob ? req.result : null)
      }
      req.onerror = () => {
        db.close()
        resolve(null)
      }
    })
  } catch {
    return null
  }
}

async function idbDelete(): Promise<void> {
  try {
    const db = await openDB()
    await new Promise<void>((resolve) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).delete(WALLPAPER_KEY)
      tx.oncomplete = () => {
        db.close()
        resolve()
      }
      tx.onerror = () => {
        db.close()
        resolve()
      }
      tx.onabort = () => {
        db.close()
        resolve()
      }
    })
  } catch {
    /* ignore */
  }
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : ''
      if (!/^data:image\/(webp|jpeg|png);base64,/i.test(result)) {
        reject(new Error('图片编码格式异常'))
        return
      }
      resolve(result)
    }
    reader.onerror = () => reject(new Error('读取压缩图片失败'))
    reader.readAsDataURL(blob)
  })
}

function canvasToBlob(canvas: HTMLCanvasElement, mime: string, quality: number): Promise<Blob | null> {
  return new Promise((resolve) => {
    canvas.toBlob((blob) => resolve(blob), mime, quality)
  })
}

async function decodeImage(file: File): Promise<{
  source: CanvasImageSource
  width: number
  height: number
  close: () => void
}> {
  if (typeof createImageBitmap === 'function') {
    const bmp = await createImageBitmap(file)
    return {
      source: bmp,
      width: bmp.width,
      height: bmp.height,
      close: () => bmp.close(),
    }
  }
  const url = await blobToDataUrl(file)
  const img = new Image()
  await new Promise<void>((resolve, reject) => {
    img.onload = () => resolve()
    img.onerror = () => reject(new Error('无法解码所选图片，请更换 JPEG / PNG / WebP'))
    img.src = url
  })
  return {
    source: img,
    width: img.naturalWidth,
    height: img.naturalHeight,
    close: () => {
      img.src = ''
    },
  }
}

async function encodeWithinBudget(
  source: CanvasImageSource,
  srcW: number,
  srcH: number,
): Promise<{ blob: Blob; width: number; height: number }> {
  let edge = WALLPAPER_MAX_EDGE
  const canvas = document.createElement('canvas')
  const ctx = canvas.getContext('2d')
  if (!ctx) throw new Error('当前浏览器不支持画布压缩')

  for (let pass = 0; pass < 3; pass++) {
    const scale = Math.min(1, edge / Math.max(srcW, srcH))
    const w = Math.max(1, Math.round(srcW * scale))
    const h = Math.max(1, Math.round(srcH * scale))
    canvas.width = w
    canvas.height = h
    ctx.clearRect(0, 0, w, h)
    ctx.drawImage(source, 0, 0, w, h)

    for (const mime of ['image/webp', 'image/jpeg']) {
      for (const quality of [0.78, 0.66, 0.54]) {
        const blob = await canvasToBlob(canvas, mime, quality)
        if (!blob || (mime === 'image/webp' && blob.type !== 'image/webp')) break
        if (blob.size <= WALLPAPER_MAX_OUTPUT_BYTES) {
          return { blob, width: w, height: h }
        }
      }
    }
    edge = Math.round(edge * 0.75)
  }
  throw new Error('图片细节过于复杂，压缩后仍超过 256 KiB，请换一张更简洁的图片')
}

async function readHeaderDimensions(file: File): Promise<{ width: number; height: number } | null> {
  try {
    const buf = await file.slice(0, 65536).arrayBuffer()
    const v = new DataView(buf)
    if (buf.byteLength >= 24 && v.getUint32(0) === 0x89504e47 && v.getUint32(12) === 0x49484452) {
      return { width: v.getUint32(16), height: v.getUint32(20) }
    }
    if (buf.byteLength >= 30 && v.getUint32(0) === 0x52494646 && v.getUint32(8) === 0x57454250) {
      const chunk = v.getUint32(12)
      if (chunk === 0x56503858) {
        const w = 1 + (v.getUint8(24) | (v.getUint8(25) << 8) | (v.getUint8(26) << 16))
        const h = 1 + (v.getUint8(27) | (v.getUint8(28) << 8) | (v.getUint8(29) << 16))
        return { width: w, height: h }
      }
      if (chunk === 0x56503820 && v.getUint8(23) === 0x9d && v.getUint8(24) === 0x01 && v.getUint8(25) === 0x2a) {
        return { width: v.getUint16(26, true) & 0x3fff, height: v.getUint16(28, true) & 0x3fff }
      }
      if (chunk === 0x5650384c && v.getUint8(20) === 0x2f) {
        const bits = v.getUint32(21, true)
        return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 }
      }
    }
    if (buf.byteLength >= 4 && v.getUint16(0) === 0xffd8) {
      let off = 2
      while (off + 4 <= buf.byteLength) {
        if (v.getUint8(off) !== 0xff) break
        while (off < buf.byteLength && v.getUint8(off) === 0xff) off++
        if (off >= buf.byteLength) break
        const marker = v.getUint8(off++)
        if (marker === 0xd9 || marker === 0xda) break
        if (off + 2 > buf.byteLength) break
        const len = v.getUint16(off)
        if (len < 2 || off + len > buf.byteLength) break
        if ((marker >= 0xc0 && marker <= 0xc3) && len >= 7) {
          return { height: v.getUint16(off + 3), width: v.getUint16(off + 5) }
        }
        off += len
      }
    }
  } catch {
    /* fall through to full decode check */
  }
  return null
}

export async function saveWallpaperFile(file: File): Promise<PreparedWallpaper> {
  if (!ALLOWED_MIMES.has(file.type)) {
    throw new Error('仅支持 JPEG、PNG 或 WebP 格式图片')
  }
  if (file.size <= 0 || file.size > WALLPAPER_MAX_INPUT_BYTES) {
    throw new Error('图片原文件不能超过 6 MiB')
  }
  const headerDims = await readHeaderDimensions(file)
  if (headerDims && (headerDims.width <= 0 || headerDims.height <= 0 || headerDims.width * headerDims.height > WALLPAPER_MAX_PIXELS)) {
    throw new Error('图片像素过高（上限 1600 万像素），请先裁剪或压缩后再选择')
  }
  const decoded = await decodeImage(file)
  try {
    if (decoded.width <= 0 || decoded.height <= 0 || decoded.width * decoded.height > WALLPAPER_MAX_PIXELS) {
      throw new Error('图片像素过高（上限 1600 万像素），请先裁剪或压缩后再选择')
    }
    const { blob, width, height } = await encodeWithinBudget(decoded.source, decoded.width, decoded.height)
    const dataUrl = await blobToDataUrl(blob)
    const persisted = await idbPut(blob)
    volatileDataUrl = dataUrl
    preferVolatile = !persisted
    return { blob, dataUrl, width, height, bytes: blob.size, persisted }
  } finally {
    decoded.close()
  }
}

export async function loadWallpaperDataUrl(forceStored = false): Promise<string | null> {
  if (!forceStored && preferVolatile && volatileDataUrl) {
    return volatileDataUrl
  }
  const blob = await idbGet()
  if (blob && blob.size > 0 && blob.size <= WALLPAPER_MAX_OUTPUT_BYTES * 2) {
    try {
      const url = await blobToDataUrl(blob)
      volatileDataUrl = url
      preferVolatile = false
      return url
    } catch {
      return null
    }
  }
  return volatileDataUrl
}

export async function clearWallpaperStorage(): Promise<void> {
  volatileDataUrl = null
  preferVolatile = false
  await idbDelete()
}
