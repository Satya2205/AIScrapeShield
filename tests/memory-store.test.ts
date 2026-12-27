import { describe, expect, it } from "vitest";
import { MemoryStore } from "../src/index.js";

describe("MemoryStore", () => {
  it("increments within a window and resets after expiration", () => {
    const store = new MemoryStore();
    const first = store.increment("1.2.3.4", 10_000, 1_000);
    const second = store.increment("1.2.3.4", 10_000, 5_000);
    const rolled = store.increment("1.2.3.4", 10_000, 11_001);

    expect(first).toEqual({ count: 1, resetAt: 11_000 });
    expect(second).toEqual({ count: 2, resetAt: 11_000 });
    expect(rolled).toEqual({ count: 1, resetAt: 21_001 });
  });

  it("enforces maxEntries cap using LRU eviction", () => {
    const store = new MemoryStore({ maxEntries: 2 });
    store.increment("a", 10_000, 1_000);
    store.increment("b", 10_000, 1_000);
    // Touch "a" so "b" becomes least recently used.
    store.increment("a", 10_000, 1_500);
    store.increment("c", 10_000, 2_000);

    expect(store.size).toBe(2);
    // "b" should have been evicted, so counting it again starts at 1.
    expect(store.increment("b", 10_000, 2_500).count).toBe(1);
  });

  it("prunes expired entries and handles reset/clear", () => {
    const store = new MemoryStore();
    store.increment("old", 1_000, 1_000);
    store.increment("fresh", 10_000, 1_000);
    expect(store.pruneExpired(5_000)).toBe(1);
    expect(store.size).toBe(1);

    store.reset("fresh");
    expect(store.size).toBe(0);

    store.increment("x", 1_000, 1_000);
    store.clear();
    expect(store.size).toBe(0);
  });

  it("validates invalid maxEntries and windowMs", () => {
    expect(() => new MemoryStore({ maxEntries: 0 })).toThrow(RangeError);
    const store = new MemoryStore();
    expect(() => store.increment("a", 0)).toThrow(RangeError);
    expect(() => store.increment("a", -100)).toThrow(RangeError);
  });
});
