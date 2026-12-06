import { parse } from "tldts";
import { normalizeEmailDomain } from "./email-address";

/*
 * Email domains that many unrelated people share: consumer mail providers, address relays and
 * disposable inboxes. Nobody at such a domain gets an organization for it (auto domain orgs,
 * docs/app-protocol.md). The list cannot be complete; a missed domain gets one organization that
 * everyone at it joins. Add domains here, and nowhere else.
 */

/** Domains matched with all their subdomains. */
const CONSUMER_DOMAINS: ReadonlySet<string> = new Set([
  // Google, Apple, Microsoft, Yahoo (the brands below cover their other country domains)
  "gmail.com",
  "googlemail.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "msn.com",
  "passport.com",
  "ymail.com",
  "rocketmail.com",
  // Privacy-focused and independent providers
  "proton.me",
  "protonmail.com",
  "protonmail.ch",
  "pm.me",
  "fastmail.com",
  "fastmail.fm",
  "hey.com",
  "zoho.com",
  "zohomail.com",
  "tutanota.com",
  "tutanota.de",
  "tuta.io",
  "tuta.com",
  "posteo.de",
  "mailbox.org",
  "hushmail.com",
  "runbox.com",
  "mailfence.com",
  // Portals and ISPs
  "gmx.com",
  "gmx.net",
  "gmx.de",
  "web.de",
  "mail.com",
  "email.com",
  "aim.com",
  "lycos.com",
  "inbox.com",
  "t-online.de",
  "freenet.de",
  "orange.fr",
  "wanadoo.fr",
  "free.fr",
  "sfr.fr",
  "laposte.net",
  "libero.it",
  "virgilio.it",
  "tiscali.it",
  "seznam.cz",
  "wp.pl",
  "o2.pl",
  "interia.pl",
  "onet.pl",
  "mail.ru",
  "inbox.ru",
  "bk.ru",
  "list.ru",
  "rambler.ru",
  "ukr.net",
  "comcast.net",
  "verizon.net",
  "att.net",
  "sbcglobal.net",
  "bellsouth.net",
  "cox.net",
  "charter.net",
  "earthlink.net",
  "btinternet.com",
  "sky.com",
  "virginmedia.com",
  "ntlworld.com",
  "bigpond.com",
  "shaw.ca",
  "rogers.com",
  "sympatico.ca",
  "rediffmail.com",
  "uol.com.br",
  "bol.com.br",
  "terra.com.br",
  // China, Korea, Japan
  "qq.com",
  "foxmail.com",
  "163.com",
  "126.com",
  "yeah.net",
  "sina.com",
  "sina.cn",
  "sohu.com",
  "aliyun.com",
  "naver.com",
  "daum.net",
  "hanmail.net",
  "kakao.com",
  "nate.com",
  "docomo.ne.jp",
  "ezweb.ne.jp",
  "softbank.ne.jp",
  "i.softbank.jp",
  // Address relays (Hide My Email, Firefox Relay, DuckDuckGo, SimpleLogin, addy.io)
  "privaterelay.appleid.com",
  "mozmail.com",
  "duck.com",
  "simplelogin.com",
  "simplelogin.co",
  "slmail.me",
  "addy.io",
  "anonaddy.com",
  "anonaddy.me",
  // Disposable inboxes
  "mailinator.com",
  "guerrillamail.com",
  "guerrillamail.net",
  "sharklasers.com",
  "grr.la",
  "yopmail.com",
  "10minutemail.com",
  "temp-mail.org",
  "tempmail.com",
  "maildrop.cc",
  "trashmail.com",
  "dispostable.com",
  "getnada.com",
  "mailnesia.com",
  "throwawaymail.com",
]);

/**
 * Brands that run consumer mail on many country domains: the registrable domain's label in front
 * of its public suffix (`yahoo` in `yahoo.co.uk`, `outlook` in `outlook.com.br`).
 */
const CONSUMER_BRAND_LABELS: ReadonlySet<string> = new Set([
  "gmail",
  "googlemail",
  "yahoo",
  "hotmail",
  "outlook",
  "live",
  "windowslive",
  "aol",
  "gmx",
  "yandex",
  "icloud",
  "protonmail",
]);

/**
 * True when `domain` (an email domain, any case) is, or is under, a consumer or shared mailbox
 * domain: `gmail.com`, `us.yahoo.com`, `yahoo.co.jp`, `privaterelay.appleid.com`.
 */
export function isConsumerEmailDomain(domain: string): boolean {
  const clean = domain.trim().toLowerCase().replace(/^@+/, "");
  if (!clean) return false;
  // The domain itself or any parent: `mail.yahoo.com`, and relays that are a subdomain of a larger
  // registrable domain (`privaterelay.appleid.com`).
  for (let d = clean; d.includes("."); d = d.slice(d.indexOf(".") + 1)) {
    if (CONSUMER_DOMAINS.has(d)) return true;
  }
  const { domainWithoutSuffix } = parse(clean, { allowPrivateDomains: false });
  return Boolean(domainWithoutSuffix && CONSUMER_BRAND_LABELS.has(domainWithoutSuffix));
}

/**
 * The domain an auto domain organization would be for, for a user signing in with `email`: its
 * domain exactly as verified, or null when it is not a registrable domain (a bare public suffix)
 * or is a consumer or shared mailbox domain.
 */
export function autoDomainOrgDomain(email: string): string | null {
  const at = email.lastIndexOf("@");
  return at > 0 ? workEmailDomain(email.slice(at + 1)) : null;
}

/**
 * `raw` as a work email domain (normalized), or null when it is not a registrable domain or is a
 * consumer or shared mailbox domain.
 */
export function workEmailDomain(raw: string): string | null {
  const domain = normalizeEmailDomain(raw);
  return domain && !isConsumerEmailDomain(domain) ? domain : null;
}
