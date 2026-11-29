#!/usr/bin/env node
/**
 * WinHood Documentation Link & Anchor Consistency Verifier
 * Scans all project Markdown documentation files (root *.md and docs/*.md)
 * and verifies that every local relative file link and in-document heading anchor resolves.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function collectMarkdownFiles() {
  const files = [];
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.md')) {
      files.push(path.join(rootDir, entry.name));
    }
  }
  const docsDir = path.join(rootDir, 'docs');
  if (fs.existsSync(docsDir)) {
    for (const entry of fs.readdirSync(docsDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.md')) {
        files.push(path.join(docsDir, entry.name));
      }
    }
  }
  return files.sort((a, b) => a.localeCompare(b));
}

function stripFencedCodeBlocks(markdown) {
  const lines = markdown.split(/\r?\n/);
  const out = [];
  let inFence = false;
  for (const line of lines) {
    if (line.trimStart().startsWith('```')) {
      inFence = !inFence;
      out.push('');
      continue;
    }
    out.push(inFence ? '' : line);
  }
  return out;
}

function stripInlineCodeSpans(line) {
  let result = '';
  let inCode = false;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '`') {
      inCode = !inCode;
      continue;
    }
    if (!inCode) {
      result += line[i];
    }
  }
  return result;
}

/**
 * Linear-time O(n) Markdown link target extractor — avoids regex backtracking (S8786).
 */
function extractMarkdownLinkTargets(line) {
  const targets = [];
  const clean = stripInlineCodeSpans(line);
  let idx = 0;
  while (idx < clean.length) {
    const openBracket = clean.indexOf('[', idx);
    if (openBracket === -1) break;
    const closeBracket = clean.indexOf(']', openBracket + 1);
    if (closeBracket === -1) break;
    if (clean[closeBracket + 1] === '(') {
      const closeParen = clean.indexOf(')', closeBracket + 2);
      if (closeParen !== -1) {
        const raw = clean.slice(closeBracket + 2, closeParen).trim();
        if (raw) {
          targets.push(raw);
        }
        idx = closeParen + 1;
        continue;
      }
    }
    idx = closeBracket + 1;
  }
  return targets;
}

function toGitHubHeadingSlug(headingText) {
  return headingText
    .trim()
    .toLowerCase()
    .replaceAll(/[`*_~]/g, '')
    .replaceAll(/[^\p{L}\p{N}\s-]/gu, '')
    .replaceAll(/\s+/g, '-')
    .replaceAll(/-+/g, '-')
    .replace(/^-/, '')
    .replace(/-$/, '');
}

function collectHeadingSlugs(lines) {
  const slugs = new Set();
  const seenCounts = new Map();
  for (const line of lines) {
    const trimmed = line.trimStart();
    if (!trimmed.startsWith('#')) continue;
    let level = 0;
    while (level < trimmed.length && trimmed[level] === '#') {
      level += 1;
    }
    if (level === 0 || level > 6 || trimmed[level] !== ' ') continue;
    const baseSlug = toGitHubHeadingSlug(trimmed.slice(level + 1));
    if (!baseSlug) continue;
    const count = seenCounts.get(baseSlug) ?? 0;
    seenCounts.set(baseSlug, count + 1);
    slugs.add(count === 0 ? baseSlug : `${baseSlug}-${count}`);
  }
  return slugs;
}

const mdFiles = collectMarkdownFiles();
const brokenLinks = [];
let checkedLinks = 0;
let checkedAnchors = 0;

for (const mdFile of mdFiles) {
  const relSource = path.relative(rootDir, mdFile).replaceAll('\\', '/');
  const lines = stripFencedCodeBlocks(fs.readFileSync(mdFile, 'utf8'));
  const headingSlugs = collectHeadingSlugs(lines);

  for (let i = 0; i < lines.length; i++) {
    const targets = extractMarkdownLinkTargets(lines[i]);
    for (const target of targets) {
      const rawTarget = target.startsWith('<') && target.endsWith('>') ? target.slice(1, -1).trim() : target;
      if (!rawTarget) continue;
      if (
        rawTarget.startsWith('http://') ||
        rawTarget.startsWith('https://') ||
        rawTarget.startsWith('mailto:') ||
        rawTarget.startsWith('data:') ||
        rawTarget.includes('{{')
      ) {
        continue;
      }

      if (rawTarget.startsWith('#')) {
        const anchor = decodeURIComponent(rawTarget.slice(1)).toLowerCase().replace(/^-+/, '');
        if (!anchor) continue;
        checkedAnchors += 1;
        if (!headingSlugs.has(anchor)) {
          brokenLinks.push({
            source: relSource,
            line: i + 1,
            target: rawTarget,
          });
        }
        continue;
      }

      const [targetPath] = rawTarget.split('#');
      if (!targetPath) continue;

      const cleanTarget = targetPath.split('?')[0].trim();
      if (!cleanTarget) continue;

      checkedLinks += 1;
      const resolved = cleanTarget.startsWith('/')
        ? path.join(rootDir, cleanTarget.slice(1))
        : path.resolve(path.dirname(mdFile), cleanTarget);

      if (!fs.existsSync(resolved)) {
        brokenLinks.push({
          source: relSource,
          line: i + 1,
          target: rawTarget,
        });
      }
    }
  }
}

if (brokenLinks.length > 0) {
  console.error(
    `[WinHood Doc Links FAILED] ${brokenLinks.length} broken internal markdown link(s)/anchor(s) across ${mdFiles.length} files:`
  );
  for (const b of brokenLinks) {
    console.error(` - ${b.source}:${b.line} -> ${b.target}`);
  }
  process.exit(1);
}

console.log(
  `[WinHood Doc Links PASSED] Verified ${checkedLinks} internal link(s) and ${checkedAnchors} heading anchor(s) across ${mdFiles.length} Markdown files with 0 broken references.`
);
