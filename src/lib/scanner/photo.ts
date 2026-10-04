/**
 * scanner/photo.ts — client-side helpers for screenshot uploads.
 *
 * The Message Scanner accepts a photo/screenshot of a suspicious message.
 * Files are validated here, then downscaled and re-encoded as JPEG in the
 * browser so the payload stays well under the 5 MiB argument limit of Convex
 * node actions before it is sent to the AI-vision reader.
 */

export const MAX_PHOTO_BYTES = 5 * 1024 * 1024; // 5 MB original file cap
export const PHOTO_ACCEPT_TYPES = ["image/png", "image/jpeg", "image/webp"];
export const PHOTO_ACCEPT_ATTR = PHOTO_ACCEPT_TYPES.join(",");

/** Node-action argument cap (~5 MiB) with headroom for JSON overhead. */
const MAX_BASE64_CHARS = 4_000_000;

/** Returns a human-readable error, or null when the file is acceptable. */
export function validatePhotoFile(file: File): string | null {
  if (!PHOTO_ACCEPT_TYPES.includes(file.type)) {
    return "Unsupported image format — upload a PNG, JPG or WEBP screenshot.";
  }
  if (file.size > MAX_PHOTO_BYTES) {
    return `Image is ${formatBytes(file.size)} — the limit is ${formatBytes(MAX_PHOTO_BYTES)}.`;
  }
  return null;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export interface CompressedPhoto {
  /** Raw base64 (no `data:` prefix), ready for the vision action. */
  base64: string;
  mimeType: "image/jpeg";
}

async function loadImageElement(file: File): Promise<HTMLImageElement> {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.decoding = "async";
    img.src = url;
    await img.decode();
    return img;
  } finally {
    URL.revokeObjectURL(url);
  }
}

function toScaledJpeg(img: HTMLImageElement, maxDim: number, quality: number): string {
  const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
  const width = Math.max(1, Math.round(img.naturalWidth * scale));
  const height = Math.max(1, Math.round(img.naturalHeight * scale));

  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas is not available in this browser.");

  // JPEG has no alpha channel — fill white so transparent screenshots stay legible.
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(img, 0, 0, width, height);

  const dataUrl = canvas.toDataURL("image/jpeg", quality);
  return dataUrl.slice(dataUrl.indexOf(",") + 1);
}

/**
 * Downscale + re-encode an uploaded screenshot until it fits the payload cap.
 * Keeps text in the image readable (1600px longest edge at high quality first,
 * then progressively smaller fallbacks for pathological files).
 */
export async function compressPhotoForScan(file: File): Promise<CompressedPhoto> {
  const img = await loadImageElement(file);
  if (!img.naturalWidth || !img.naturalHeight) {
    throw new Error("That image could not be decoded — try re-exporting it as a PNG.");
  }

  const attempts = [
    { maxDim: 1600, quality: 0.8 },
    { maxDim: 1100, quality: 0.6 },
    { maxDim: 800, quality: 0.45 },
  ];
  for (const a of attempts) {
    const base64 = toScaledJpeg(img, a.maxDim, a.quality);
    if (base64.length <= MAX_BASE64_CHARS) return { base64, mimeType: "image/jpeg" };
  }
  throw new Error("This photo is too large to upload even after compression.");
}
