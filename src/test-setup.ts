/**
 * Test setup for Bun's built-in runner.
 *
 * `bun:test` ships its own type declarations; the project's base config does
 * not reference them, so this file pulls the ambient types in for the whole
 * suite. Re-exporting nothing — the triple-slash reference is what resolves
 * `bun:test` for `describe/it/expect`/`beforeEach`/`afterEach` globals.
 *
 * `/// <reference types="bun/types" />` is required to be at the very top of a
 * source file to take effect.
 */
export {};
