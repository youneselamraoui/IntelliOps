const initialAuditHash = "00000000";

export function fnv1a32(value) {
  let result = 2166136261;
  for (const byte of new TextEncoder().encode(value)) {
    result ^= byte;
    result = Math.imul(result, 16777619);
  }
  return (result >>> 0).toString(16).padStart(8, "0");
}

export function buildAuditChain(entries) {
  return entries.reduce((chain, text) => {
    const previous = chain.length > 0 ? chain[chain.length - 1].hash : initialAuditHash;
    const entry = { text, previous, hash: fnv1a32(previous + text) };
    return [...chain, entry];
  }, []);
}

export function verifyAuditChain(entries) {
  return entries.every((entry, index) => {
    const previous = index > 0 ? entries[index - 1].hash : initialAuditHash;
    return entry.previous === previous && entry.hash === fnv1a32(previous + entry.text);
  });
}
