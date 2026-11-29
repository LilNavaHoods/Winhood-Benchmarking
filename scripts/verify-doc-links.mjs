#!/usr/bin/env node
/**
 * WinHood Documentation Link & Consistency Verifier
 * Scans all project Markdown documentation files (root *.md and docs/*.md)
 * and verifies that every local relative link resolves to an existing file.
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
  return files.sort();
}

function stripCodeBlocks(markdown) {
  return markdown.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]+`/g, '');
}

const mdFiles = collectMarkdownFiles();
const brokenLinks = [];
let checkedLinks = 0;

for (const mdFile of mdFiles) {
  const relSource = path.relative(rootDir, mdFile).replace(/\\/g, '/');
  const content = stripCodeBlocks(fs.readFileSync(mdFile, 'utf8'));
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const linkMatches = line.matchAll(/!?\[[^\]]*\]\(([^)]+)\)/g);
    for (const m of linkMatches) {
      const rawTarget = (m[1] || '').trim().replace(/^<|>$/g, '');
      if (!rawTarget) continue;
      // Ignore external URLs, mailto, anchor-only links, and template placeholders
      if (
        rawTarget.startsWith('http://') ||
        rawTarget.startsWith('https://') ||
        rawTarget.startsWith('mailto:') ||
        rawTarget.startsWith('#') ||
        rawTarget.startsWith('data:') ||
        rawTarget.includes('{{')
      ) {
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
    `[WinHood Doc Links FAILED] ${brokenLinks.length} broken internal markdown link(s) across ${mdFiles.length} files:`
  );
  for (const b of brokenLinks) {
    console.error(` - ${b.source}:${b.line} -> ${b.target}`);
  }
  process.exit(1);
}

console.log(
  `[WinHood Doc Links PASSED] Verified ${checkedLinks} internal link(s) across ${mdFiles.length} Markdown files with 0 broken references.`
);
