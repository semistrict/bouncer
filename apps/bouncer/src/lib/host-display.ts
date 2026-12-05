import { parse } from "tldts";

export interface ParsedHostDisplay {
  /** Exact full hostname (including port when non-default), e.g. `d7.semistrict.com` or `127.0.0.1:4321`. */
  fullHostname: string;
  /** Exact full URL (protocol + host + path/query when present), never truncated. */
  fullUrl: string;
  /** Protocol prefix, e.g. `https://`. */
  protocol: string;
  /** Leading subdomain plus trailing dot, e.g. `d7.` or `staging.`, or `""` when none. */
  subdomainPrefix: string;
  /**
   * Effective registrable domain according to the Public Suffix List (including PRIVATE
   * shared-hosting suffixes such as `herokuapp.com`, `github.io`, `vercel.app`, `workers.dev`).
   * Falls back to raw hostname for IP addresses, `localhost`, or bare suffixes.
   */
  registrableDomain: string;
  /** Public suffix from the PSL (e.g. `com`, `co.uk`, `herokuapp.com`), or null for IPs/localhost. */
  publicSuffix: string | null;
  /** True when the hostname sits under a PRIVATE Public Suffix List domain (e.g. `*.herokuapp.com`). */
  isPrivatePublicSuffix: boolean;
  /** Port suffix including leading colon (e.g. `:4321`), or `""`. */
  port: string;
  /** Pathname + query string (omitting a lone trailing `/` when the input had no path). */
  pathAndQuery: string;
}

/**
 * Parses an origin or redirect URL against the Mozilla / GitHub Public Suffix List
 * (ICANN + PRIVATE sections) so consent screens can always show the full, untruncated
 * hostname and URL while emphasizing the true registrable domain boundary.
 */
export function parseHostDisplay(rawUrl: string): ParsedHostDisplay {
  const trimmed = rawUrl.trim();
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    return {
      fullHostname: trimmed,
      fullUrl: trimmed,
      protocol: "",
      subdomainPrefix: "",
      registrableDomain: trimmed,
      publicSuffix: null,
      isPrivatePublicSuffix: false,
      port: "",
      pathAndQuery: "",
    };
  }

  const protocol = `${parsedUrl.protocol}//`;
  const hostname = parsedUrl.hostname;
  const port = parsedUrl.port ? `:${parsedUrl.port}` : "";
  const fullHostname = `${hostname}${port}`;

  // Preserve pathname + search (omit a bare "/" only if input was an origin-only URL)
  const hasExplicitPath =
    parsedUrl.pathname !== "/" || Boolean(parsedUrl.search) || trimmed.endsWith("/");
  const pathAndQuery = hasExplicitPath ? `${parsedUrl.pathname}${parsedUrl.search}` : "";
  const fullUrl = `${protocol}${fullHostname}${pathAndQuery}`;

  const psl = parse(hostname, { allowPrivateDomains: true });

  if (psl.isIp || !psl.domain) {
    return {
      fullHostname,
      fullUrl,
      protocol,
      subdomainPrefix: "",
      registrableDomain: hostname,
      publicSuffix: psl.publicSuffix,
      isPrivatePublicSuffix: Boolean(psl.isPrivate),
      port,
      pathAndQuery,
    };
  }

  const subdomainPrefix = psl.subdomain ? `${psl.subdomain}.` : "";
  return {
    fullHostname,
    fullUrl,
    protocol,
    subdomainPrefix,
    registrableDomain: psl.domain,
    publicSuffix: psl.publicSuffix,
    isPrivatePublicSuffix: Boolean(psl.isPrivate),
    port,
    pathAndQuery,
  };
}

/**
 * Returns true if the given bare domain string is itself a Public Suffix List entry
 * (ICANN TLD like `co.uk`/`com`, or PRIVATE shared suffix like `herokuapp.com`/`github.io`)
 * with no tenant/registrable label in front of it.
 */
export function isBarePublicSuffix(domain: string): boolean {
  const clean = domain.trim().toLowerCase().replace(/^@+/, "");
  if (!clean) return false;
  const psl = parse(clean, { allowPrivateDomains: true });
  return Boolean((psl.isIcann || psl.isPrivate) && !psl.domain);
}
