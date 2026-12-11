import type { FetchLike } from "./types.js";

export interface CachedJsonOptions {
  ttlSeconds: number;
  headers?: Record<string, string>;
  fetcher?: FetchLike;
  useEdgeCache?: boolean;
}

export interface CachedJsonResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  errorText?: string;
  cacheHit?: boolean;
}

function getEdgeCache(): Cache | null {
  try {
    if (
      typeof caches !== "undefined" &&
      caches !== null &&
      "default" in caches
    ) {
      return (caches as unknown as { default: Cache }).default;
    }
  } catch {
    // Ignore when running outside Cloudflare Workers (e.g. Vitest / Node)
  }
  return null;
}

export async function fetchCachedJson<T>(
  url: string,
  options: CachedJsonOptions,
): Promise<CachedJsonResult<T>> {
  const fetcher = options.fetcher ?? fetch;
  const shouldCache = options.useEdgeCache !== false && !options.fetcher;
  const edgeCache = shouldCache ? getEdgeCache() : null;
  const cacheKey = new Request(url, { method: "GET" });

  if (edgeCache) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        const data = (await hit.json()) as T;
        return { ok: true, status: hit.status, data, cacheHit: true };
      }
    } catch {
      // Fall through to origin fetch on cache errors
    }
  }

  let response: Response;
  try {
    response = await fetcher(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        ...options.headers,
      },
    });
  } catch (err) {
    return {
      ok: false,
      status: 502,
      errorText: err instanceof Error ? err.message : "Upstream fetch failed",
    };
  }

  if (!response.ok) {
    let errorText = response.statusText || `HTTP ${response.status}`;
    try {
      const text = await response.text();
      if (text) errorText = text.slice(0, 200);
    } catch {
      // ignore
    }
    return { ok: false, status: response.status, errorText };
  }

  let data: T;
  try {
    data = (await response.json()) as T;
  } catch {
    return { ok: false, status: 502, errorText: "Invalid JSON from upstream" };
  }

  if (edgeCache && options.ttlSeconds > 0) {
    try {
      const toCache = new Response(JSON.stringify(data), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": `public, s-maxage=${options.ttlSeconds}`,
        },
      });
      await edgeCache.put(cacheKey, toCache);
    } catch {
      // Never fail request if cache write fails
    }
  }

  return { ok: true, status: response.status, data, cacheHit: false };
}
