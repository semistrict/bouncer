import { describe, expect, it } from "vitest";
import { autoDomainOrgDomain, isConsumerEmailDomain } from "./consumer-email-domains";

describe("consumer and shared mailbox domains", () => {
  it("matches the consumer providers the request names", () => {
    for (const domain of [
      "gmail.com",
      "googlemail.com",
      "icloud.com",
      "me.com",
      "mac.com",
      "outlook.com",
      "hotmail.com",
      "live.com",
      "msn.com",
      "yahoo.com",
      "ymail.com",
      "proton.me",
      "protonmail.com",
      "pm.me",
      "fastmail.com",
      "hey.com",
      "aol.com",
      "zoho.com",
      "yandex.ru",
      "gmx.com",
      "gmx.net",
      "mail.com",
      "tutanota.com",
      "tuta.io",
      "tuta.com",
      "qq.com",
      "163.com",
      "126.com",
      "naver.com",
    ]) {
      expect(isConsumerEmailDomain(domain), domain).toBe(true);
    }
  });

  it("matches a brand's other country domains, subdomains, and any case", () => {
    expect(isConsumerEmailDomain("yahoo.co.uk")).toBe(true);
    expect(isConsumerEmailDomain("yahoo.co.jp")).toBe(true);
    expect(isConsumerEmailDomain("hotmail.fr")).toBe(true);
    expect(isConsumerEmailDomain("outlook.com.br")).toBe(true);
    expect(isConsumerEmailDomain("mail.yahoo.com")).toBe(true);
    expect(isConsumerEmailDomain("GMail.COM")).toBe(true);
    expect(isConsumerEmailDomain("@gmail.com")).toBe(true);
  });

  it("matches address relays and disposable inboxes, including Apple's relay under appleid.com", () => {
    expect(isConsumerEmailDomain("privaterelay.appleid.com")).toBe(true);
    expect(isConsumerEmailDomain("mozmail.com")).toBe(true);
    expect(isConsumerEmailDomain("duck.com")).toBe(true);
    expect(isConsumerEmailDomain("mailinator.com")).toBe(true);
    // Apple's own domain (its employees) is not the relay.
    expect(isConsumerEmailDomain("appleid.com")).toBe(false);
  });

  it("leaves work domains alone, including ones that only contain a brand", () => {
    for (const domain of [
      "langchain.dev",
      "acme.com",
      "acme.dev",
      "eng.acme.com",
      "hotmail.acme.com",
      "gmailer.io",
      "notyahoo.com",
    ]) {
      expect(isConsumerEmailDomain(domain), domain).toBe(false);
    }
  });
});

describe("autoDomainOrgDomain", () => {
  it("is the email's domain, exactly as verified, for a work address", () => {
    expect(autoDomainOrgDomain("alice@langchain.dev")).toBe("langchain.dev");
    expect(autoDomainOrgDomain("Bob@ENG.Acme.com")).toBe("eng.acme.com");
  });

  it("is null for consumer mail, bare public suffixes and malformed addresses", () => {
    expect(autoDomainOrgDomain("alice@gmail.com")).toBeNull();
    expect(autoDomainOrgDomain("alice@abc.privaterelay.appleid.com")).toBeNull();
    expect(autoDomainOrgDomain("alice@github.io")).toBeNull();
    expect(autoDomainOrgDomain("alice@co.uk")).toBeNull();
    expect(autoDomainOrgDomain("no-at-sign")).toBeNull();
    expect(autoDomainOrgDomain("@acme.com")).toBeNull();
  });
});
