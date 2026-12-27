import { isIP } from "node:net";
import type { IpFilterConfig, IpFilterResult } from "../types/index.js";

interface ParsedRule {
  readonly raw: string;
  readonly version: 4 | 6;
  readonly network: bigint;
  readonly mask: bigint;
}

const IPV4_MAPPED_PREFIX = 0xffffn << 32n;
const IPV4_MASK = 0xffffffffn;
const IPV6_MASK = (1n << 128n) - 1n;

function ipv4ToBigInt(ip: string): bigint {
  const octets = ip.split(".");
  let value = 0n;
  for (const octet of octets) {
    value = (value << 8n) | BigInt(Number(octet));
  }
  return value;
}

function expandIpv6Groups(address: string): number[] {
  let working = address.toLowerCase();

  // Handle embedded dotted-quad IPv4 suffix (e.g., "::ffff:192.0.2.1").
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.includes(".")) {
    const tail = working.slice(lastColon + 1);
    if (isIP(tail) !== 4) {
      throw new Error(`Invalid embedded IPv4 address in "${address}".`);
    }
    const v4 = ipv4ToBigInt(tail);
    const high = Number((v4 >> 16n) & 0xffffn).toString(16);
    const low = Number(v4 & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) {
    throw new Error(`Invalid IPv6 address "${address}".`);
  }

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];

  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) {
    throw new Error(`Invalid IPv6 address "${address}".`);
  }
  if (missing < 0) {
    throw new Error(`Invalid IPv6 address "${address}".`);
  }

  const full = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...right];
  return full.map((group) => Number.parseInt(group, 16));
}

function ipv6ToBigInt(ip: string): bigint {
  const groups = expandIpv6Groups(ip);
  let value = 0n;
  for (const group of groups) {
    value = (value << 16n) | BigInt(group);
  }
  return value;
}

function bigIntToIpv4(value: bigint): string {
  return [
    Number((value >> 24n) & 0xffn),
    Number((value >> 16n) & 0xffn),
    Number((value >> 8n) & 0xffn),
    Number(value & 0xffn)
  ].join(".");
}

function unwrapIpv4Mapped(ipv6Value: bigint): bigint | null {
  if ((ipv6Value & ~IPV4_MASK) === IPV4_MAPPED_PREFIX) {
    return ipv6Value & IPV4_MASK;
  }
  return null;
}

/**
 * Normalizes an IP string:
 * - trims whitespace and IPv6 brackets
 * - strips IPv6 zone identifiers (e.g., "%eth0")
 * - converts IPv4-mapped IPv6 addresses ("::ffff:192.0.2.1") to IPv4 ("192.0.2.1")
 *   so attackers cannot bypass IPv4 rules via dual-stack notation.
 */
export function normalizeIp(rawIp: string): string {
  if (!rawIp) {
    return "";
  }
  let cleaned = rawIp.trim();
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIndex = cleaned.indexOf("%");
  if (zoneIndex !== -1) {
    cleaned = cleaned.slice(0, zoneIndex);
  }

  const version = isIP(cleaned);
  if (version === 4) {
    return cleaned;
  }
  if (version === 6) {
    const v6Value = ipv6ToBigInt(cleaned);
    const mappedV4 = unwrapIpv4Mapped(v6Value);
    if (mappedV4 !== null) {
      return bigIntToIpv4(mappedV4);
    }
    return cleaned.toLowerCase();
  }
  return "";
}

export function isValidIp(rawIp: string): boolean {
  return normalizeIp(rawIp) !== "";
}

function buildMask(bits: number, prefix: number): bigint {
  if (prefix === 0) {
    return 0n;
  }
  const fullMask = (1n << BigInt(bits)) - 1n;
  return (fullMask << BigInt(bits - prefix)) & fullMask;
}

function parseRule(rawRule: string): ParsedRule {
  // Reject control characters before trimming so malformed/injected rules fail loudly.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(rawRule)) {
    throw new Error("IP filter rule contains illegal control characters.");
  }
  const trimmed = rawRule.trim();
  if (!trimmed) {
    throw new Error("IP filter rule must not be empty.");
  }

  const slashParts = trimmed.split("/");
  if (slashParts.length > 2) {
    throw new Error(`Invalid CIDR rule "${rawRule}".`);
  }

  const rawAddress = slashParts[0] ?? "";
  const normalized = normalizeIp(rawAddress);
  const version = isIP(normalized);
  if (version !== 4 && version !== 6) {
    throw new Error(`Invalid IP address in filter rule "${rawRule}".`);
  }

  // If the rule itself was "::ffff:192.0.2.0/120", keep 128-bit interpretation
  // when a CIDR prefix is explicitly present so the prefix length stays accurate.
  const rawStripped = rawAddress.trim().replace(/^\[|\]$/g, "").split("%")[0] ?? "";
  const hasExplicitPrefix = slashParts.length === 2;
  const rawVersion = isIP(rawStripped);

  if (hasExplicitPrefix && rawVersion === 6) {
    const prefixStr = slashParts[1] ?? "";
    if (!/^\d+$/.test(prefixStr)) {
      throw new Error(`Invalid CIDR prefix in rule "${rawRule}".`);
    }
    const prefix = Number(prefixStr);
    if (prefix < 0 || prefix > 128) {
      throw new Error(`IPv6 CIDR prefix must be between 0 and 128 in rule "${rawRule}".`);
    }
    const mask = buildMask(128, prefix);
    const network = ipv6ToBigInt(rawStripped) & mask;
    return { raw: trimmed, version: 6, network, mask };
  }

  const maxPrefix = version === 4 ? 32 : 128;
  let prefix = maxPrefix;
  if (hasExplicitPrefix) {
    const prefixStr = slashParts[1] ?? "";
    if (!/^\d+$/.test(prefixStr)) {
      throw new Error(`Invalid CIDR prefix in rule "${rawRule}".`);
    }
    prefix = Number(prefixStr);
    if (prefix < 0 || prefix > maxPrefix) {
      throw new Error(
        `IPv${version} CIDR prefix must be between 0 and ${maxPrefix} in rule "${rawRule}".`
      );
    }
  }

  const mask = buildMask(maxPrefix, prefix);
  const addressValue = version === 4 ? ipv4ToBigInt(normalized) : ipv6ToBigInt(normalized);
  const network = (version === 4 ? addressValue & IPV4_MASK : addressValue & IPV6_MASK) & mask;
  return { raw: trimmed, version, network, mask };
}

function matchesRule(candidateVersion: 4 | 6, candidateValue: bigint, rule: ParsedRule): boolean {
  if (candidateVersion === rule.version) {
    return (candidateValue & rule.mask) === rule.network;
  }

  // Allow dual-stack comparison for IPv4 addresses against IPv4-mapped IPv6 rules.
  if (candidateVersion === 4 && rule.version === 6) {
    const asMappedV6 = IPV4_MAPPED_PREFIX | candidateValue;
    return (asMappedV6 & rule.mask) === rule.network;
  }

  return false;
}

/**
 * Evaluates IPv4, IPv6, IPv4-mapped IPv6, and CIDR allowlists/denylists.
 *
 * Precedence: denylist > allowlist > neutral.
 * Denylist takes priority as a fail-safe against overly broad allowlist CIDRs.
 */
export class IpFilter {
  private readonly allowRules: readonly ParsedRule[];
  private readonly denyRules: readonly ParsedRule[];

  constructor(config: IpFilterConfig = {}) {
    this.allowRules = (config.allowlist ?? []).map(parseRule);
    this.denyRules = (config.denylist ?? []).map(parseRule);
  }

  check(rawIp: string): IpFilterResult {
    const normalizedIp = normalizeIp(rawIp);
    const version = isIP(normalizedIp);
    if (version !== 4 && version !== 6) {
      return { status: "neutral", normalizedIp: "" };
    }

    const value = version === 4 ? ipv4ToBigInt(normalizedIp) : ipv6ToBigInt(normalizedIp);

    for (const rule of this.denyRules) {
      if (matchesRule(version, value, rule)) {
        return {
          status: "denylisted",
          normalizedIp,
          matchedRule: rule.raw
        };
      }
    }

    for (const rule of this.allowRules) {
      if (matchesRule(version, value, rule)) {
        return {
          status: "allowlisted",
          normalizedIp,
          matchedRule: rule.raw
        };
      }
    }

    return { status: "neutral", normalizedIp };
  }
}
