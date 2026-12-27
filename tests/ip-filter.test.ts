import { describe, expect, it } from "vitest";
import { IpFilter, isValidIp, normalizeIp } from "../src/index.js";

describe("IpFilter", () => {
  it("normalizes IPv4, IPv6, brackets, zone IDs, and IPv4-mapped IPv6", () => {
    expect(normalizeIp(" 192.0.2.5 ")).toBe("192.0.2.5");
    expect(normalizeIp("::ffff:192.0.2.5")).toBe("192.0.2.5");
    expect(normalizeIp("[2001:db8::1]")).toBe("2001:db8::1");
    expect(normalizeIp("fe80::1%eth0")).toBe("fe80::1");
    expect(normalizeIp("not-an-ip")).toBe("");
    expect(isValidIp("10.0.0.1")).toBe(true);
    expect(isValidIp("999.999.999.999")).toBe(false);
  });

  it("matches exact IPv4 and CIDR ranges", () => {
    const filter = new IpFilter({
      allowlist: ["10.0.0.0/8", "203.0.113.7"],
      denylist: ["198.51.100.0/24"]
    });

    expect(filter.check("10.42.1.9").status).toBe("allowlisted");
    expect(filter.check("203.0.113.7").status).toBe("allowlisted");
    expect(filter.check("198.51.100.44").status).toBe("denylisted");
    expect(filter.check("198.51.101.44").status).toBe("neutral");
  });

  it("prevents IPv4-mapped IPv6 bypass of IPv4 denylist rules", () => {
    const filter = new IpFilter({ denylist: ["192.0.2.0/24"] });
    const result = filter.check("::ffff:192.0.2.55");
    expect(result.status).toBe("denylisted");
    expect(result.normalizedIp).toBe("192.0.2.55");
  });

  it("matches IPv6 exact and CIDR rules including IPv4-mapped IPv6 CIDR", () => {
    const filter = new IpFilter({
      allowlist: ["2001:db8::/32"],
      denylist: ["::ffff:203.0.113.0/120"]
    });

    expect(filter.check("2001:db8:abcd::42").status).toBe("allowlisted");
    expect(filter.check("2001:db9::1").status).toBe("neutral");
    expect(filter.check("203.0.113.88").status).toBe("denylisted");
  });

  it("gives denylist priority over allowlist", () => {
    const filter = new IpFilter({
      allowlist: ["10.0.0.0/8"],
      denylist: ["10.0.0.99"]
    });
    expect(filter.check("10.0.0.99").status).toBe("denylisted");
    expect(filter.check("10.0.0.100").status).toBe("allowlisted");
  });

  it("rejects malformed rules eagerly at construction", () => {
    expect(() => new IpFilter({ denylist: ["bad-ip"] })).toThrow();
    expect(() => new IpFilter({ denylist: ["192.0.2.1/33"] })).toThrow();
    expect(() => new IpFilter({ allowlist: ["2001:db8::/129"] })).toThrow();
    expect(() => new IpFilter({ allowlist: ["192.0.2.1/abc"] })).toThrow();
  });
});
