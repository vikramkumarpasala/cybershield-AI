/**
 * Ambient type declarations for Bun's built-in test runner.
 *
 * The Vite + React project's base TS config does not reference Bun's type
 * packages, and this offline-first test suite relies on `bun:test`
 * (`describe`, `it`, `expect`, `beforeEach`, `afterEach`). Rather than adding
 * a npm devDependency, this file declares the module our tests import so
 * `tsc -b --noEmit` and `bun test` agree.
 */

// `declare module` is an ambient module declaration. It is legal at top level
// of a .d.ts / script file and provides types for `import "bun:test"`.
declare module "bun:test" {
  export function describe(name: string, fn: () => void): void;
  export function describe(name: string, fn: () => Promise<void>): void;
  export function it(name: string, fn: () => void): void;
  export function it(name: string, fn: () => Promise<void>): void;
  export function beforeEach(fn: () => void | Promise<void>): void;
  export function afterEach(fn: () => void | Promise<void>): void;
  export const expect: (value: unknown) => {
    toBe(value: unknown): void;
    toBeInstanceOf(expected: new (...args: unknown[]) => unknown): void;
    toBeGreaterThanOrEqual(n: number): void;
    toBeLessThanOrEqual(n: number): void;
    toHaveLength(n: number): void;
    toHaveProperty(key: string, value?: unknown): void;
    toMatchObject(value: Record<string, unknown>): void;
    toContainItem(item: unknown): void;
    toThrow(message?: string | RegExp): void;
    toBeTrue(): void;
    toBeFalse(): void;
    toBeNaN(): void;
    toBeNull(): void;
    toBeUndefined(): void;
    toBeDefined(): void;
    toBeInstanceOf(expected: new (...args: unknown[]) => unknown): void;
    toEqual(value: unknown): void;
    toStrictEqual(value: unknown): void;
  };
}

// Make the file a module so top-level `declare module` is accepted.
export {};
