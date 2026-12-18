// Minimal JSON-RPC client with timeout and response validation.

export class RpcError extends Error {
  readonly code?: number;
  constructor(message: string, code?: number) { super(message); this.code = code; }
}

let nextId = 1;

const MAX_RESPONSE_BYTES = 20_000_000;

export async function rpc<T = unknown>(url: string, method: string, params: unknown[] = [], timeoutMs = 10_000): Promise<T> {
  const id = nextId++;
  const ctrl = new AbortController();
  // One deadline covers connect, headers AND body, so a slow-dripping RPC cannot hang a scan.
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let text: string;
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      signal: ctrl.signal,
    });
    if (!res.ok) throw new RpcError(`${method}: HTTP ${res.status}`);
    if (!res.body) throw new RpcError(`${method}: empty response`);
    const chunks: Uint8Array[] = []; let size = 0;
    const reader = res.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_RESPONSE_BYTES) { ctrl.abort(); throw new RpcError(`${method}: response too large`); }
      chunks.push(value);
    }
    text = Buffer.concat(chunks).toString('utf8');
  } catch (e) {
    if (e instanceof RpcError) throw e;
    throw new RpcError(ctrl.signal.aborted ? `${method}: timed out after ${timeoutMs} ms` : `${method}: ${(e as Error).message}`);
  } finally {
    clearTimeout(timer);
  }
  let body: { id?: number; result?: T; error?: { code: number; message: string } };
  try { body = JSON.parse(text); } catch { throw new RpcError(`${method}: invalid JSON response`); }
  if (body.error) throw new RpcError(`${method}: ${body.error.message}`, body.error.code);
  if (body.id !== id || !('result' in body)) throw new RpcError(`${method}: malformed response`);
  return body.result as T;
}

export const hexToBigInt = (h: unknown): bigint => {
  if (typeof h !== 'string' || !/^0x[0-9a-fA-F]*$/.test(h)) throw new RpcError('expected hex quantity');
  return h === '0x' ? 0n : BigInt(h);
};
