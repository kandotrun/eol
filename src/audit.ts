import { checkEol, normalizeVersion } from "./eol.js";
import { checkVulnsBatch, emptySeverityCounts, normalizeEcosystem } from "./osv.js";
import type {
  AuditItemInput,
  AuditItemResult,
  AuditResult,
  EolCheckResult,
  FetchLike,
  SeverityLevel,
} from "./types.js";

export const MAX_AUDIT_ITEMS = 20;

export async function runAudit(
  rawItems: AuditItemInput[],
  options?: { now?: Date; fetcher?: FetchLike; perItemVulnLimit?: number },
): Promise<AuditResult> {
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    throw new Error("items must be a non-empty array (max 20)");
  }
  if (rawItems.length > MAX_AUDIT_ITEMS) {
    throw new Error(`items exceeds maximum of ${MAX_AUDIT_ITEMS}`);
  }

  const now = options?.now ?? new Date();
  const fetcher = options?.fetcher;
  const perItemVulnLimit = options?.perItemVulnLimit ?? 5;

  // Deduplicate EOL product fetches by lowercase trimmed product name
  const eolCache = new Map<string, Promise<EolCheckResult>>();
  const getProductEol = (product: string, version?: string) => {
    const key = `${product.trim().toLowerCase()}::${version?.trim() ?? ""}`;
    let p = eolCache.get(key);
    if (!p) {
      p = checkEol({
        product,
        version,
        includeEol: true,
        limit: 5,
        now,
        fetcher,
      });
      eolCache.set(key, p);
    }
    return p;
  };

  // Collect OSV query items with their original indices
  const vulnIndices: number[] = [];
  const vulnQueries: Array<{
    ecosystem: string;
    packageName: string;
    version?: string;
  }> = [];

  for (let i = 0; i < rawItems.length; i++) {
    const item = rawItems[i];
    if (item?.package?.trim() && item?.ecosystem?.trim()) {
      vulnIndices.push(i);
      vulnQueries.push({
        ecosystem: item.ecosystem.trim(),
        packageName: item.package.trim(),
        version: item.version?.trim() || undefined,
      });
    }
  }

  // Execute EOL checks & OSV batch in parallel
  const eolPromises = rawItems.map(async (item): Promise<AuditItemResult["eol"]> => {
    const product = item?.product?.trim();
    if (!product) return undefined;
    try {
      const res = await getProductEol(product, item.version);
      if (res.requestedVersion && !res.matchedCycle) {
        return {
          product: res.product,
          label: res.label,
          cycle: null,
          status: "NOT_FOUND",
          isLts: false,
          eolFrom: null,
          eolDaysRemaining: null,
          eoasFrom: null,
          eoasDaysRemaining: null,
          latest: res.cycles[0]?.latest ?? null,
          normalizedVersion: res.normalizedVersion,
          rangeNormalized: res.rangeNormalized,
          error: `Cycle not found for version "${res.requestedVersion}"`,
        };
      }
      const target = res.matchedCycle ?? res.cycles[0] ?? null;
      return {
        product: res.product,
        label: res.label,
        cycle: target?.cycle ?? null,
        status: target?.status ?? "UNKNOWN",
        isLts: target?.isLts ?? false,
        eolFrom: target?.eolFrom ?? null,
        eolDaysRemaining: target?.eolDaysRemaining ?? null,
        eoasFrom: target?.eoasFrom ?? null,
        eoasDaysRemaining: target?.eoasDaysRemaining ?? null,
        latest: target?.latest ?? null,
        normalizedVersion: res.normalizedVersion,
        rangeNormalized: res.rangeNormalized,
      };
    } catch (err) {
      const norm = item.version
        ? normalizeVersion(item.version)
        : { normalized: "", rangeNormalized: false };
      return {
        product,
        label: product,
        cycle: null,
        status: "NOT_FOUND",
        isLts: false,
        eolFrom: null,
        eolDaysRemaining: null,
        eoasFrom: null,
        eoasDaysRemaining: null,
        latest: null,
        normalizedVersion: norm.normalized || null,
        rangeNormalized: norm.rangeNormalized,
        error: err instanceof Error ? err.message : "EOL check failed",
      };
    }
  });

  const [eolResults, vulnBatchResults] = await Promise.all([
    Promise.all(eolPromises),
    checkVulnsBatch(vulnQueries, { perItemLimit: perItemVulnLimit, fetcher }),
  ]);

  const vulnByIndex = new Map<number, AuditItemResult["vulns"]>();
  for (let k = 0; k < vulnIndices.length; k++) {
    const idx = vulnIndices[k];
    const query = vulnQueries[k];
    const result = vulnBatchResults[k];
    if ("error" in result) {
      const norm = query.version
        ? normalizeVersion(query.version)
        : { normalized: "", rangeNormalized: false };
      vulnByIndex.set(idx, {
        ecosystem: normalizeEcosystem(query.ecosystem),
        package: query.packageName,
        version: norm.normalized || null,
        rangeNormalized: norm.rangeNormalized,
        total: 0,
        counts: emptySeverityCounts(),
        safeFix: null,
        unfixedCount: 0,
        topVulns: [],
        error: result.error,
      });
    } else {
      vulnByIndex.set(idx, {
        ecosystem: result.ecosystem,
        package: result.package,
        version: result.version,
        rangeNormalized: result.rangeNormalized,
        total: result.total,
        counts: result.counts,
        safeFix: result.safeFix,
        unfixedCount: result.unfixedCount,
        topVulns: result.vulns,
      });
    }
  }

  let eolCount = 0;
  let eoasCount = 0;
  let activeCount = 0;
  let vulnerableItems = 0;
  let totalVulns = 0;
  const totalCounts = emptySeverityCounts();

  const items: AuditItemResult[] = rawItems.map((input, idx) => {
    const eol = eolResults[idx];
    const vulns = vulnByIndex.get(idx);

    if (!eol && !vulns) {
      return {
        input,
        error: "Specify product and/or package + ecosystem",
      };
    }

    if (eol) {
      if (eol.status === "EOL") eolCount += 1;
      else if (eol.status === "EOAS") eoasCount += 1;
      else if (eol.status === "ACTIVE") activeCount += 1;
    }

    if (vulns && !vulns.error) {
      if (vulns.total > 0) vulnerableItems += 1;
      totalVulns += vulns.total;
      for (const sev of [
        "CRITICAL",
        "HIGH",
        "MODERATE",
        "LOW",
        "UNKNOWN",
      ] as SeverityLevel[]) {
        totalCounts[sev] += vulns.counts[sev];
      }
    }

    const res: AuditItemResult = { input };
    if (eol) res.eol = eol;
    if (vulns) res.vulns = vulns;
    return res;
  });

  return {
    checkedAt: now.toISOString().slice(0, 10),
    total: items.length,
    summary: {
      eolCount,
      eoasCount,
      activeCount,
      vulnerableItems,
      totalVulns,
      counts: totalCounts,
    },
    items,
  };
}
