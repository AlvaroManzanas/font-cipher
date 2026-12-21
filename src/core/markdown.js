import { fromMarkdown } from "mdast-util-from-markdown";
import { gfm } from "micromark-extension-gfm";
import { gfmFromMarkdown } from "mdast-util-gfm";
import { HOMOGLYPHS, ZERO_WIDTH } from "./constants.js";
import { perturb } from "./perturbation.js";
import { randomBelow } from "./util.js";

const FRONT_MATTER = /^---\r?\n[\s\S]*?\r?\n---(?:[ \t]*\r?\n|$)/;
const LRI = "\u2066";
const RLO = "\u202E";
const PDF = "\u202C";
const PDI = "\u2069";
const INVISIBLE = new Set([...ZERO_WIDTH, LRI, RLO, PDF, PDI, "\u034F"]);
const INVERSE = new Map(Object.entries(HOMOGLYPHS).flatMap(([key, values]) => values.map((value) => [value, key])));
const PROTECTED_INLINE =
  /(?:https?:\/\/[^\s<>()[\]]+|mailto:[^\s<>()[\]]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|&[A-Za-z#0-9]+;|\\[!-/:-@[-`{-~]|:(?:[a-z0-9_+-]+):|\[![A-Z]+\]|\$[^$\n]+\$|\\\[[\s\S]*?\\\]|\$\$[\s\S]*?\$\$)/g;
const SKIP_TYPES = new Set(["code", "inlineCode", "html", "image", "imageReference", "yaml"]);
const PASS_MARKER = /^<!-- font-cipher:passphrase(?::([0-9a-f]+))? -->\r?\n/;

function passphraseDigest(passphrase, body) {
  let hash = 2166136261;
  for (const character of `font-cipher:${passphrase}\n${body}`) {
    hash = Math.imul(hash ^ character.codePointAt(0), 16777619) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

export function markdownRandom(passphrase) {
  if (passphrase === undefined || passphrase === null || passphrase === "") return randomBelow;
  if (typeof passphrase !== "string") throw new TypeError("Passphrase must be a string");
  let state = 2166136261;
  for (const character of passphrase) {
    state = Math.imul(state ^ character.codePointAt(0), 16777619) >>> 0;
  }
  if (!state) state = 1;
  return (limit) => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state % limit;
  };
}

function parse(source) {
  const front = source.match(FRONT_MATTER)?.[0] ?? "";
  const body = source.slice(front.length);
  const tree = fromMarkdown(body, {
    extensions: [gfm()],
    mdastExtensions: [gfmFromMarkdown()]
  });
  return { front, body, tree };
}

function cipherParts(text, random, bidi) {
  let out = "";
  let cursor = 0;
  for (const match of text.matchAll(PROTECTED_INLINE)) {
    out += perturb(text.slice(cursor, match.index), { random, bidi });
    out += match[0];
    cursor = match.index + match[0].length;
  }
  return out + perturb(text.slice(cursor), { random, bidi });
}

function collect(tree, body, options) {
  const ranges = [];
  const add = (node, skip = false) => {
    const start = node.position?.start?.offset;
    const end = node.position?.end?.offset;
    if (skip || !Number.isInteger(start) || !Number.isInteger(end) || end <= start) return;
    ranges.push({ start, end, raw: body.slice(start, end) });
  };

  const walk = (node, context = "prose") => {
    if (!node || !node.position) return;
    if (SKIP_TYPES.has(node.type)) return;
    if (node.type === "text") {
      if (context !== "skip") add(node);
      return;
    }
    if (node.type === "heading") {
      if (!options.cipherHeadings) return;
      for (const child of node.children ?? []) walk(child, context);
      return;
    }
    if (node.type === "link") {
      const raw = body.slice(node.position.start.offset, node.position.end.offset);
      const label = node.children?.map((child) => child.value ?? "").join("") ?? "";
      const autolink = raw.startsWith("<") || label === node.url || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(label);
      if (autolink) return;
      for (const child of node.children ?? []) walk(child, context);
      return;
    }
    if (node.type === "linkReference" || node.type === "imageReference") {
      // Collapsed and shortcut references use the visible label as the id.
      // Changing it would break the reference. Full references ([text][id]) are safe.
      if (node.referenceType !== "full") return;
      if (node.type === "imageReference" && !options.cipherAlt) return;
      for (const child of node.children ?? []) walk(child, context);
      return;
    }
    if (node.type === "footnoteReference") return;
    for (const child of node.children ?? []) walk(child, context);
  };

  for (const node of tree.children) walk(node);
  return ranges.sort((a, b) => a.start - b.start);
}

function decipherGraphemes(text) {
  const stack = [];
  let result = [];
  for (const character of text) {
    if (character === LRI || character === RLO) {
      stack.push({ mark: character, items: [] });
      continue;
    }
    if (character === PDF || character === PDI) {
      const frame = stack.pop();
      if (!frame) continue;
      // A chunk was stored reversed inside RLO ... PDF and must be unwound
      // before it is appended to its enclosing text.
      const items = frame.mark === RLO ? frame.items.reverse() : frame.items;
      if (stack.length) stack[stack.length - 1].items.push(...items);
      else result.push(...items);
      continue;
    }
    if (INVISIBLE.has(character)) continue;
    const item = INVERSE.get(character) ?? character;
    if (stack.length) stack[stack.length - 1].items.push(item);
    else result.push(item);
  }
  // Unclosed bidi controls are left in source order; there should not be any
  // in output produced by perturb(), but tolerate truncated input gracefully.
  for (const frame of stack) {
    const items = frame.mark === RLO ? frame.items.reverse() : frame.items;
    result.push(...items);
  }
  return result.join("");
}

/**
 * Cipher Markdown text while leaving every code block, inline code span and
 * syntax marker untouched. Code stays copyable byte-for-byte.
 */
export function cipherMarkdown(source, options = {}) {
  if (typeof source !== "string") throw new TypeError("Markdown must be a string");
  const settings = {
    passphrase: options.passphrase,
    cipherHeadings: Boolean(options.cipherHeadings),
    cipherAlt: Boolean(options.cipherAlt),
    plainText: options.plainText !== false
  };
  const random = markdownRandom(settings.passphrase);
  const { front, body, tree } = parse(source);
  const ranges = collect(tree, body, settings);
  let out = "";
  let cursor = 0;
  for (const range of ranges) {
    if (range.start < cursor) continue;
    out += body.slice(cursor, range.start) + cipherParts(range.raw, random, !settings.plainText);
    cursor = range.end;
  }
  out += body.slice(cursor);
  // The marker records that a passphrase is required plus a keyed digest of
  // the ciphered body. Recovery checks it so a different phrase cannot claim
  // to decode the file.
  return settings.passphrase
    ? `${front}<!-- font-cipher:passphrase:${passphraseDigest(settings.passphrase, out)} -->\n${out}`
    : front + out;
}

/** Recover editable Markdown from a ciphered document. */
export function decipherMarkdown(source, options = {}) {
  if (typeof source !== "string") throw new TypeError("Markdown must be a string");
  const front = source.match(FRONT_MATTER)?.[0] ?? "";
  let body = source.slice(front.length);
  const marker = body.match(PASS_MARKER);
  if (marker) {
    if (!options.passphrase) {
      throw new Error("This file was ciphered with a passphrase. Enter it before recovering it.");
    }
    const expected = marker[1];
    if (expected && passphraseDigest(options.passphrase, body.slice(marker[0].length)) !== expected) {
      throw new Error("Wrong passphrase. The Markdown was not recovered.");
    }
    body = body.slice(marker[0].length);
  }
  const tree = fromMarkdown(body, {
    extensions: [gfm()],
    mdastExtensions: [gfmFromMarkdown()]
  });
  const ranges = collect(tree, body, {
    cipherHeadings: true,
    cipherAlt: true
  });
  let out = "";
  let cursor = 0;
  for (const range of ranges) {
    if (range.start < cursor) continue;
    out += body.slice(cursor, range.start) + decipherGraphemes(range.raw);
    cursor = range.end;
  }
  out += body.slice(cursor);
  return front + out;
}
