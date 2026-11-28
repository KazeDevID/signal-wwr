/**
 * Bidirectional JSON <-> Binary Buffer hydration utilities so Ruby / external
 * JSON-RPC bridges can freely pass Uint8Array / Buffer fields (jpegThumbnail,
 * messageSecret, mediaKey, fileSha256, waveform, etc.) inside WAProto hashes.
 */
export function hydrateProtoBuffers(value) {
  if (value === null || value === undefined) return value;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return value;

  if (Array.isArray(value)) {
    return value.map((item) => hydrateProtoBuffers(item));
  }

  if (typeof value === "object") {
    if (value.__type === "Buffer" && typeof value.data === "string") {
      return Buffer.from(value.data, "base64");
    }
    if (value.type === "Buffer" && Array.isArray(value.data)) {
      return Buffer.from(value.data);
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[k] = hydrateProtoBuffers(v);
      }
    }
    return out;
  }

  return value;
}

export function serializeProtoBuffers(value) {
  if (value === null || value === undefined) return value;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return {
      __type: "Buffer",
      data: Buffer.from(value).toString("base64")
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => serializeProtoBuffers(item));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[k] = serializeProtoBuffers(v);
      }
    }
    return out;
  }
  return value;
}
