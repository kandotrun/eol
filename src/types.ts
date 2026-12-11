export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

// --- endoflife.date API v1 ---

export interface EolProductSummary {
  name: string;
  aliases?: string[];
  label: string;
  category: string;
  tags?: string[];
  uri: string;
}

export interface EolProductsResponse {
  schema_version?: string;
  generated_at?: string;
  total: number;
  result: EolProductSummary[];
}

export interface EolLatestRelease {
  name: string;
  date?: string | null;
  link?: string | null;
}

export interface EolRelease {
  name: string;
  codename?: string | null;
  label?: string | null;
  releaseDate?: string | null;
  isLts?: boolean | null;
  ltsFrom?: string | null;
  isEoas?: boolean | null;
  eoasFrom?: string | null;
  isEol?: boolean | null;
  eolFrom?: string | null;
  isEoes?: boolean | null;
  eoesFrom?: string | null;
  isDiscontinued?: boolean | null;
  discontinuedFrom?: string | null;
  isMaintained?: boolean | null;
  latest?: EolLatestRelease | null;
}

export interface EolProductDetail {
  name: string;
  aliases?: string[];
  label: string;
  category: string;
  tags?: string[];
  versionCommand?: string | null;
  links?: {
    html?: string | null;
    releasePolicy?: string | null;
  } | null;
  releases: EolRelease[];
}

export interface EolProductResponse {
  schema_version?: string;
  generated_at?: string;
  last_modified?: string;
  result: EolProductDetail;
}

// --- Normalized EOL ---

export type SupportStatus = "ACTIVE" | "EOAS" | "EOL" | "UNKNOWN";

export interface NormalizedCycle {
  cycle: string;
  label: string;
  codename: string | null;
  status: SupportStatus;
  isLts: boolean;
  ltsFrom: string | null;
  releaseDate: string | null;
  eoasFrom: string | null;
  eoasDaysRemaining: number | null;
  eolFrom: string | null;
  eolDaysRemaining: number | null;
  isEol: boolean;
  isEoas: boolean;
  isMaintained: boolean;
  latest: string | null;
  latestDate: string | null;
}

export interface EolCheckResult {
  product: string;
  requestedProduct: string;
  label: string;
  category: string;
  tags: string[];
  url: string;
  versionCommand: string | null;
  requestedVersion: string | null;
  normalizedVersion: string | null;
  rangeNormalized: boolean;
  matchedCycle: NormalizedCycle | null;
  cycles: NormalizedCycle[];
  totalCycles: number;
  activeCycles: number;
  eolCycles: number;
  checkedAt: string;
}

export interface ProductSearchResult {
  query: string | null;
  category: string | null;
  tag: string | null;
  totalTracked: number;
  matched: number;
  products: Array<{
    name: string;
    label: string;
    category: string;
    aliases: string[];
    tags: string[];
  }>;
}

// --- OSV.dev API v1 ---

export interface OsvSeverity {
  type: string;
  score: string;
}

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type: string;
  repo?: string;
  events?: OsvRangeEvent[];
}

export interface OsvAffected {
  package?: {
    name?: string;
    ecosystem?: string;
    purl?: string;
  };
  ranges?: OsvRange[];
  versions?: string[];
  database_specific?: Record<string, unknown>;
}

export interface OsvReference {
  type?: string;
  url?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  published?: string;
  severity?: OsvSeverity[];
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
    [key: string]: unknown;
  };
  affected?: OsvAffected[];
  references?: OsvReference[];
}

export interface OsvQueryResponse {
  vulns?: OsvVuln[];
}

export interface OsvBatchEntry {
  vulns?: Array<{ id: string; modified?: string }>;
}

export interface OsvBatchResponse {
  results?: OsvBatchEntry[];
}

// --- Normalized OSV ---

export type SeverityLevel = "CRITICAL" | "HIGH" | "MODERATE" | "LOW" | "UNKNOWN";

export interface SeverityCounts {
  CRITICAL: number;
  HIGH: number;
  MODERATE: number;
  LOW: number;
  UNKNOWN: number;
}

export interface NormalizedVuln {
  id: string;
  cve: string | null;
  severity: SeverityLevel;
  cvss: number | null;
  summary: string;
  fixed: string | null;
  fixedVersions: string[];
  published: string | null;
  modified: string | null;
  url: string;
}

export interface VulnCheckResult {
  ecosystem: string;
  requestedEcosystem: string;
  package: string;
  version: string | null;
  requestedVersion: string | null;
  rangeNormalized: boolean;
  total: number;
  counts: SeverityCounts;
  safeFix: string | null;
  unfixedCount: number;
  vulns: NormalizedVuln[];
  truncated: boolean;
}

// --- Batch Audit ---

export interface AuditItemInput {
  product?: string;
  package?: string;
  ecosystem?: string;
  version?: string;
}

export interface AuditItemResult {
  input: AuditItemInput;
  eol?: {
    product: string;
    label: string;
    cycle: string | null;
    status: SupportStatus | "NOT_FOUND";
    isLts: boolean;
    eolFrom: string | null;
    eolDaysRemaining: number | null;
    eoasFrom: string | null;
    eoasDaysRemaining: number | null;
    latest: string | null;
    normalizedVersion: string | null;
    rangeNormalized: boolean;
    error?: string;
  };
  vulns?: {
    ecosystem: string;
    package: string;
    version: string | null;
    rangeNormalized: boolean;
    total: number;
    counts: SeverityCounts;
    safeFix: string | null;
    unfixedCount: number;
    topVulns: NormalizedVuln[];
    error?: string;
  };
  error?: string;
}

export interface AuditResult {
  checkedAt: string;
  total: number;
  summary: {
    eolCount: number;
    eoasCount: number;
    activeCount: number;
    vulnerableItems: number;
    totalVulns: number;
    counts: SeverityCounts;
  };
  items: AuditItemResult[];
}
