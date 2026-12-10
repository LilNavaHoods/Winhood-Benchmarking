import {
  buildPackMetadata,
  createRuleSpec,
  matchesLanguages,
  scanLines,
  type ExecutableRuleSpec,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, IssueKind, SoftwareQualityImpact, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-auth-crypto-hotspots';
const JS_TS: SupportedAstLanguage[] = ['TypeScript', 'JavaScript'];
const MULTI_APP: SupportedAstLanguage[] = ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go', 'C#', 'PHP'];

function hasJwtNoneAlgorithm(line: string): boolean {
  const callIdx = line.search(/jwt\.(?:verify|sign|decode)\s*\(/i);
  if (callIdx < 0) return false;
  const openIdx = line.indexOf('(', callIdx);
  const closeIdx = line.indexOf(')', openIdx + 1);
  const args = (closeIdx > openIdx ? line.slice(openIdx + 1, closeIdx) : line.slice(openIdx + 1)).toLowerCase();
  const match = /\balgorithms?\s*[:=]\s*/.exec(args);
  if (!match) return false;
  const rest = args.slice(match.index + match[0].length);
  if (rest.startsWith('[')) {
    const endBracket = rest.indexOf(']');
    const arrSlice = endBracket >= 0 ? rest.slice(0, endBracket) : rest;
    return arrSlice.includes("'none'") || arrSlice.includes('"none"');
  }
  return rest.startsWith("'none'") || rest.startsWith('"none"');
}

function containsNestedQuantifier(pattern: string): boolean {
  const stack: boolean[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '(') {
      stack.push(false);
    } else if ((ch === '+' || ch === '*') && stack.length > 0) {
      stack[stack.length - 1] = true;
    } else if (ch === ')' && stack.length > 0) {
      const hadQuant = stack.pop() === true;
      const next = pattern[i + 1] || '';
      const repeated = next === '+' || next === '*' || (next === '{' && /^\{\d+,\s*\}/.test(pattern.slice(i + 1, i + 12)));
      if (hadQuant && repeated) return true;
      if (hadQuant && stack.length > 0) {
        stack[stack.length - 1] = true;
      }
    }
  }
  return false;
}

function hasReDoSRegexPattern(line: string): boolean {
  const regExpCall = /\bnew\s+RegExp\s*\(/.exec(line);
  if (regExpCall) {
    return containsNestedQuantifier(line.slice(regExpCall.index + regExpCall[0].length));
  }
  const firstSlash = line.indexOf('/');
  const lastSlash = line.lastIndexOf('/');
  if (firstSlash < 0 || lastSlash <= firstSlash) return false;
  return containsNestedQuantifier(line.slice(firstSlash + 1, lastSlash));
}

interface CryptoRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  issueKind: IssueKind;
  cwe: string;
  owasp2025: string[];
  asvs?: string[];
  cleanCodeAttribute?: CleanCodeAttribute;
  impacts?: SoftwareQualityImpact[];
  tags: string[];
  languages: SupportedAstLanguage[];
  effortMinutes: number;
  remediation: string;
  evidenceRequirement: string;
  sampleFilePath: string;
  positiveExamples: string[];
  negativeExamples: string[];
  evaluate: ExecutableRuleSpec['evaluate'];
}

function cryptoRule(cfg: CryptoRuleInput): ExecutableRuleSpec {
  const mappedSeverity =
    cfg.severity === 'BLOCKER' ? 'BLOCKER' : cfg.severity === 'CRITICAL' || cfg.severity === 'HIGH' ? 'HIGH' : 'MEDIUM';
  return createRuleSpec({
    ruleId: `wh-sec:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'SAST',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: cfg.owasp2025[0] || 'A04:2025',
    issueKind: cfg.issueKind,
    cleanCodeAttribute: cfg.cleanCodeAttribute || 'TRUSTWORTHY',
    impacts: cfg.impacts || [{ softwareQuality: 'SECURITY', severity: mappedSeverity }],
    standards: {
      owasp2025: cfg.owasp2025,
      asvs: cfg.asvs || ['6.2.2'],
      pciDss: ['3.5.1'],
      nistSsdf: ['PW.4'],
    },
    tags: [
      'security',
      ...(cfg.issueKind === 'SECURITY_HOTSPOT' ? ['hotspot'] : []),
      ...cfg.tags,
    ],
    languages: cfg.languages,
    requiresAst: false,
    effortMinutes: cfg.effortMinutes,
    remediation: cfg.remediation,
    evidenceRequirement: cfg.evidenceRequirement,
    positiveExamples: cfg.positiveExamples,
    negativeExamples: cfg.negativeExamples,
    sampleFilePath: cfg.sampleFilePath,
    appliesTo: matchesLanguages(cfg.languages),
    evaluate: cfg.evaluate,
  });
}

export const AUTH_CRYPTO_HOTSPOTS_SPECS: ExecutableRuleSpec[] = [
  // --- Cryptography (8 rules) ---
  cryptoRule({
    id: 'CRY-001',
    title: 'Weak MD5 cryptographic hash used for passwords or signatures',
    description: 'MD5 is cryptographically broken and vulnerable to collision attacks; review usage for password hashing or digital integrity.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-328',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'weak-hash', 'md5'],
    languages: MULTI_APP,
    effortMinutes: 20,
    remediation: 'Replace MD5 with SHA-256/SHA-512 for digests or Argon2id/scrypt/PBKDF2 for password hashing.',
    evidenceRequirement: 'File path, line number, and MD5 digest invocation.',
    sampleFilePath: 'src/hasher.ts',
    positiveExamples: ['const digest = crypto.createHash("md5").update(secret).digest("hex");'],
    negativeExamples: ['const digest = crypto.createHash("sha256").update(secret).digest("hex");'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?:createHash\s*\(\s*['"]md5['"]|hashlib\.md5\s*\(|MessageDigest\.getInstance\s*\(\s*["']MD5["']|md5\.New\s*\()/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-002',
    title: 'Weak SHA-1 cryptographic hash used for security digests or signatures',
    description: 'SHA-1 suffers from practical collision attacks and should not be used for certificates, tokens, or password verification.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-328',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'weak-hash', 'sha1'],
    languages: MULTI_APP,
    effortMinutes: 20,
    remediation: 'Migrate to SHA-256 or SHA-384/SHA-512 for integrity and HMAC signatures.',
    evidenceRequirement: 'File path, line number, and SHA-1 hash call.',
    sampleFilePath: 'src/sign.ts',
    positiveExamples: ['const sig = crypto.createHash("sha1").update(payload).digest("hex");'],
    negativeExamples: ['const sig = crypto.createHmac("sha256", key).update(payload).digest("hex");'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?:createHash\s*\(\s*['"]sha-?1['"]|hashlib\.sha1\s*\(|MessageDigest\.getInstance\s*\(\s*["']SHA-?1["'])/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-003',
    title: 'Insecure AES-ECB block cipher mode without semantic security',
    description: 'ECB mode encrypts identical plaintext blocks to identical ciphertext blocks, leaking structural patterns and lacking authentication.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-327',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'aes-ecb'],
    languages: MULTI_APP,
    effortMinutes: 30,
    remediation: 'Switch to authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305 with unique nonces.',
    evidenceRequirement: 'File path, line number, and ECB cipher algorithm specification.',
    sampleFilePath: 'src/cipher.ts',
    positiveExamples: ['const cipher = crypto.createCipheriv("aes-256-ecb", key, null);'],
    negativeExamples: ['const cipher = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12));'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /['"](?:aes-(?:128|192|256)-ecb|AES\/ECB\/[^'"]+)['"]|MODE_ECB\b/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-004',
    title: 'Static or hardcoded cryptographic Initialization Vector (IV/Nonce)',
    description: 'Reusing a static or zero-filled IV/nonce with CBC or GCM breaks confidentiality and enables ciphertext recovery.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-329',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'static-iv'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Generate a fresh cryptographically random IV via crypto.randomBytes(12) for every encryption call.',
    evidenceRequirement: 'File path, line number, and static IV passed to createCipheriv.',
    sampleFilePath: 'src/encrypt.ts',
    positiveExamples: ['const cipher = crypto.createCipheriv("aes-256-gcm", key, Buffer.alloc(12, 0));'],
    negativeExamples: ['const iv = crypto.randomBytes(12); const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /createCipheriv\s*\([^,]+,[^,]+,\s*(?:Buffer\.alloc\s*\(\s*\d+\s*(?:,\s*0\s*)?\)|Buffer\.from\s*\(\s*['"][0-9a-f]{12,}['"]|['"][^'"]{8,}['"])/i.test(
            t
          )
      ),
  }),
  cryptoRule({
    id: 'CRY-005',
    title: 'Weak RSA key length (< 2048 bits)',
    description: 'Generating RSA keys shorter than 2048 bits provides insufficient cryptographic strength against modern factorization.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-326',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'rsa'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java'],
    effortMinutes: 20,
    remediation: 'Use at least 2048-bit (preferably 3072-bit) RSA keys or Ed25519/ECDSA P-256.',
    evidenceRequirement: 'File path, line number, and RSA key generation with < 2048 bits.',
    sampleFilePath: 'src/keygen.ts',
    positiveExamples: ['crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });'],
    negativeExamples: ['crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /(?:modulusLength|key_size|keySize)\s*[:=]\s*(?:512|768|1024)\b|KeyPairGenerator.*initialize\s*\(\s*(?:512|1024)\s*\)/i.test(t)
      ),
  }),
  cryptoRule({
    id: 'CRY-006',
    title: 'Insecure PRNG (Math.random / random.random) in security token or session context',
    description: 'Non-cryptographic pseudo-random generators produce predictable values unsuitable for tokens, OTPs, salts, or session IDs.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-338',
    owasp2025: ['A04:2025'],
    asvs: ['6.3.1'],
    tags: ['cryptography', 'prng'],
    languages: ['TypeScript', 'JavaScript', 'Python'],
    effortMinutes: 15,
    remediation: 'Use crypto.randomBytes(), crypto.randomUUID(), or Python secrets.token_hex().',
    evidenceRequirement: 'File path, line number, and PRNG usage in sensitive variable assignment.',
    sampleFilePath: 'src/sessionToken.ts',
    positiveExamples: ['const sessionToken = Math.random().toString(36).slice(2);'],
    negativeExamples: ['const sessionToken = crypto.randomBytes(32).toString("hex");'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:token|secret|nonce|salt|csrf|otp|session|apiKey|password)\w*\b[^=]*=[^;]*(?:Math\.random\s*\(\)|random\.(?:random|randint)\s*\()/i.test(
            t
          )
      ),
  }),
  cryptoRule({
    id: 'CRY-007',
    title: 'PBKDF2 key derivation with insufficient iteration count (< 100,000)',
    description: 'Low PBKDF2 iteration counts weaken resistance to offline brute-force and GPU password cracking.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-916',
    owasp2025: ['A04:2025'],
    asvs: ['2.4.4'],
    tags: ['cryptography', 'pbkdf2', 'kdf'],
    languages: ['TypeScript', 'JavaScript', 'Python'],
    effortMinutes: 20,
    remediation: 'Increase PBKDF2-HMAC-SHA512 iterations to >= 210,000 (or >= 600,000 for SHA-256) or migrate to Argon2id/scrypt.',
    evidenceRequirement: 'File path, line number, and PBKDF2 call with low iteration count.',
    sampleFilePath: 'src/kdf.ts',
    positiveExamples: ['const dk = crypto.pbkdf2Sync(password, salt, 1000, 32, "sha256");'],
    negativeExamples: ['const dk = crypto.pbkdf2Sync(password, salt, 600000, 32, "sha512");'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => {
        const m = t.match(/pbkdf2(?:Sync|_hmac)?\s*\([^,]+,[^,]+,\s*(\d+)\b/i);
        return Boolean(m && Number(m[1]) < 100_000);
      }),
  }),
  cryptoRule({
    id: 'CRY-008',
    title: 'Deprecated legacy cipher algorithm (DES, 3DES, RC4, Blowfish)',
    description: 'DES, 3DES, RC4, and Blowfish suffer from small block sizes or known keystream biases and fail modern compliance standards.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-327',
    owasp2025: ['A04:2025'],
    tags: ['cryptography', 'legacy-cipher'],
    languages: MULTI_APP,
    effortMinutes: 30,
    remediation: 'Replace legacy ciphers with AES-256-GCM or ChaCha20-Poly1305.',
    evidenceRequirement: 'File path, line number, and legacy cipher algorithm name.',
    sampleFilePath: 'src/legacyCrypto.ts',
    positiveExamples: ['const c = crypto.createCipheriv("rc4", key, "");'],
    negativeExamples: ['const c = crypto.createCipheriv("aes-256-gcm", key, iv);'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /createCipheriv\s*\(\s*['"](?:des|des-ede3|3des|rc4|bf|blowfish)/i.test(t)),
  }),

  // --- Authentication & Session (9 rules) ---
  cryptoRule({
    id: 'CRY-009',
    title: 'JWT verification allowing unsecured algorithm "none"',
    description: 'Accepting algorithm: "none" allows attackers to forge arbitrary JWT tokens without any cryptographic signature.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-347',
    owasp2025: ['A07:2025'],
    asvs: ['3.5.3'],
    tags: ['auth', 'jwt'],
    languages: ['TypeScript', 'JavaScript', 'Python'],
    effortMinutes: 25,
    remediation: 'Explicitly pin allowed asymmetric or HMAC algorithms (e.g. algorithms: ["RS256"] or ["HS256"]).',
    evidenceRequirement: 'File path, line number, and JWT algorithm "none" configuration.',
    sampleFilePath: 'src/jwtAuth.ts',
    positiveExamples: ['const claims = jwt.verify(token, secret, { algorithms: ["none", "HS256"] });'],
    negativeExamples: ['const claims = jwt.verify(token, secret, { algorithms: ["HS256"] });'],
    evaluate: (ctx) => scanLines(ctx, hasJwtNoneAlgorithm),
  }),
  cryptoRule({
    id: 'CRY-010',
    title: 'JWT decoded without cryptographic signature verification (jwt.decode)',
    description: 'Using jwt.decode() extracts unverified claims directly from Base64 without checking token authenticity.',
    severity: 'CRITICAL',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-347',
    owasp2025: ['A07:2025'],
    asvs: ['3.5.3'],
    tags: ['auth', 'jwt'],
    languages: ['TypeScript', 'JavaScript', 'Python'],
    effortMinutes: 25,
    remediation: 'Verify tokens exclusively with jwt.verify() using a trusted key and pinned algorithms.',
    evidenceRequirement: 'File path, line number, and jwt.decode() invocation.',
    sampleFilePath: 'src/authMiddleware.ts',
    positiveExamples: ['const payload = jwt.decode(authHeaderToken);'],
    negativeExamples: ['const payload = jwt.verify(authHeaderToken, publicKey, { algorithms: ["RS256"] });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bjwt\.decode\s*\([^)]+\)/.test(t) &&
          !/verify_signature['"]\s*:\s*True/i.test(t) &&
          !/options\s*=\s*\{\s*['"]verify_signature['"]\s*:\s*True/i.test(t)
      ),
  }),
  cryptoRule({
    id: 'CRY-011',
    title: 'Weak or short literal JWT signing secret hardcoded in sign/verify call',
    description: 'Signing JWTs with short hardcoded string literals enables offline brute-force key recovery and full token forgery.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-798',
    owasp2025: ['A07:2025'],
    asvs: ['2.10.4'],
    tags: ['auth', 'jwt', 'weak-secret'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Load a >= 256-bit random signing secret or asymmetric key pair from environment/KMS.',
    evidenceRequirement: 'File path, line number, and jwt.sign/verify with literal secret.',
    sampleFilePath: 'src/tokenIssuer.ts',
    positiveExamples: ['const tok = jwt.sign({ sub: user.id }, "secret123");'],
    negativeExamples: ['const tok = jwt.sign({ sub: user.id }, process.env.JWT_SIGNING_KEY!, { algorithm: "HS256" });'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bjwt\.(?:sign|verify)\s*\([^,]+,\s*['"][^'"]{1,15}['"]/.test(t)),
  }),
  cryptoRule({
    id: 'CRY-012',
    title: 'Session cookie configured with httpOnly: false',
    description: 'Disabling HttpOnly exposes session cookies to JavaScript document.cookie access during XSS attacks.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-1004',
    owasp2025: ['A07:2025'],
    asvs: ['3.4.2'],
    tags: ['session', 'cookie'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Set httpOnly: true on all authentication and session cookies.',
    evidenceRequirement: 'File path, line number, and cookie options with httpOnly: false.',
    sampleFilePath: 'src/sessionCookie.ts',
    positiveExamples: ['res.cookie("sid", token, { httpOnly: false, secure: true });'],
    negativeExamples: ['res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "strict" });'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bhttpOnly\s*:\s*false\b/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-013',
    title: 'Session cookie configured with secure: false',
    description: 'Cookies with secure: false may be transmitted over unencrypted HTTP connections, enabling session hijacking.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-614',
    owasp2025: ['A07:2025'],
    asvs: ['3.4.1'],
    tags: ['session', 'cookie'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Set secure: true on all session and authentication cookies.',
    evidenceRequirement: 'File path, line number, and cookie options with secure: false.',
    sampleFilePath: 'src/cookieSetter.ts',
    positiveExamples: ['res.cookie("session_id", sid, { httpOnly: true, secure: false });'],
    negativeExamples: ['res.cookie("session_id", sid, { httpOnly: true, secure: true });'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\b(?:cookie|session)\b[^;\n]*\bsecure\s*:\s*false\b/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-014',
    title: 'Cookie configured with sameSite: "none" without secure: true',
    description: 'Setting SameSite=None without Secure violates browser security requirements and exposes cookies to CSRF/MITM.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-1275',
    owasp2025: ['A07:2025'],
    asvs: ['3.4.3'],
    tags: ['session', 'cookie', 'csrf'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Use sameSite: "strict"/"lax" or ensure secure: true accompanies sameSite: "none".',
    evidenceRequirement: 'File path, line number, and cookie config with sameSite: "none" lacking secure: true.',
    sampleFilePath: 'src/authCookie.ts',
    positiveExamples: ['res.cookie("auth", jwtVal, { httpOnly: true, sameSite: "none" });'],
    negativeExamples: ['res.cookie("auth", jwtVal, { httpOnly: true, secure: true, sameSite: "none" });'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bsameSite\s*:\s*['"]none['"]/i.test(t) && !/\bsecure\s*:\s*true\b/i.test(t)),
  }),
  cryptoRule({
    id: 'CRY-015',
    title: 'Permissive CORS combining wildcard origin "*" with credentials: true',
    description: 'Combining Access-Control-Allow-Origin: * (or origin: true/wildcard) with credentials: true exposes authenticated endpoints to cross-origin data theft.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-942',
    owasp2025: ['A01:2025'],
    asvs: ['14.5.3'],
    tags: ['cors', 'auth'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Restrict CORS origin to an explicit trusted domain allowlist whenever credentials: true is enabled.',
    evidenceRequirement: 'File path, line number, and CORS middleware configuration.',
    sampleFilePath: 'src/corsConfig.ts',
    positiveExamples: ['app.use(cors({ origin: "*", credentials: true }));'],
    negativeExamples: ['app.use(cors({ origin: ["https://app.example.com"], credentials: true }));'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\borigin\s*:\s*(?:['"]\*['"]|\btrue\b)[^}]*\bcredentials\s*:\s*true\b|\bcredentials\s*:\s*true\b[^}]*\borigin\s*:\s*(?:['"]\*['"]|\btrue\b)/.test(
            t
          )
      ),
  }),
  cryptoRule({
    id: 'CRY-016',
    title: 'Non-constant-time equality comparison on cryptographic HMAC or signature',
    description: 'Comparing HMAC digests or authentication signatures with === or !== leaks timing side-channel information.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-208',
    owasp2025: ['A04:2025'],
    asvs: ['2.10.3'],
    tags: ['cryptography', 'timing-attack'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Use crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) after verifying equal byte lengths.',
    evidenceRequirement: 'File path, line number, and === comparison on signature/HMAC variable.',
    sampleFilePath: 'src/webhookVerify.ts',
    positiveExamples: ['if (computedSignature === receivedSignature) return true;'],
    negativeExamples: ['if (crypto.timingSafeEqual(Buffer.from(computedSignature), Buffer.from(receivedSignature))) return true;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:computed|expected|received|actual|webhook)?(?:Signature|Hmac|Digest|AuthTag)\b\s*(?:===|!==|==|!=)\s*[A-Za-z_]\w*/i.test(
            t
          ) && !/timingSafeEqual/i.test(t)
      ),
  }),
  cryptoRule({
    id: 'CRY-017',
    title: 'Plaintext password comparison without salted cryptographic hash verification',
    description: 'Comparing user.password directly against input password indicates plaintext password storage.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-256',
    owasp2025: ['A07:2025'],
    asvs: ['2.4.1'],
    tags: ['auth', 'password'],
    languages: JS_TS,
    effortMinutes: 35,
    remediation: 'Store Argon2id or scrypt salted password hashes and verify with constant-time hash comparison.',
    evidenceRequirement: 'File path, line number, and direct plaintext password equality check.',
    sampleFilePath: 'src/loginService.ts',
    positiveExamples: ['if (user.password === req.body.password) { return issueSession(user); }'],
    negativeExamples: ['if (await verifyScryptHash(req.body.password, user.passwordHash)) { return issueSession(user); }'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:user|account|record|dbUser)\.password\s*(?:===|==)\s*(?:req\.body\.password|inputPassword|password)\b/i.test(
            t
          )
      ),
  }),

  // --- Network & Transport (8 rules) ---
  cryptoRule({
    id: 'CRY-018',
    title: 'TLS certificate validation disabled via rejectUnauthorized: false',
    description: 'Disabling TLS certificate validation exposes HTTPS connections to Man-in-the-Middle (MITM) interception.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-295',
    owasp2025: ['A04:2025'],
    asvs: ['9.2.1'],
    tags: ['tls', 'network', 'mitm'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Remove rejectUnauthorized: false and supply the proper CA bundle via the ca option.',
    evidenceRequirement: 'File path, line number, and rejectUnauthorized: false option.',
    sampleFilePath: 'src/httpsClient.ts',
    positiveExamples: ['const agent = new https.Agent({ rejectUnauthorized: false });'],
    negativeExamples: ['const agent = new https.Agent({ rejectUnauthorized: true, minVersion: "TLSv1.3" });'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\brejectUnauthorized\s*:\s*false\b/.test(t)),
  }),
  cryptoRule({
    id: 'CRY-019',
    title: 'Process-wide TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0',
    description: 'Setting NODE_TLS_REJECT_UNAUTHORIZED to "0" disables certificate validation for every outbound TLS socket in the Node.js runtime.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-295',
    owasp2025: ['A04:2025'],
    asvs: ['9.2.1'],
    tags: ['tls', 'nodejs', 'mitm'],
    languages: ['TypeScript', 'JavaScript', 'Shell'],
    effortMinutes: 20,
    remediation: 'Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure NODE_EXTRA_CA_CERTS for internal CAs.',
    evidenceRequirement: 'File path, line number, and NODE_TLS_REJECT_UNAUTHORIZED=0 directive.',
    sampleFilePath: 'src/boot.ts',
    positiveExamples: ['process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";'],
    negativeExamples: ['process.env.NODE_EXTRA_CA_CERTS = "/etc/ssl/certs/corp-ca.pem";'],
    evaluate: (ctx) => scanLines(ctx, (t) => /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/.test(t)),
  }),
  cryptoRule({
    id: 'CRY-020',
    title: 'Python requests SSL certificate verification disabled (verify=False)',
    description: 'Passing verify=False to Python requests disables TLS certificate checking and allows MITM attacks.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-295',
    owasp2025: ['A04:2025'],
    asvs: ['9.2.1'],
    tags: ['tls', 'python', 'mitm'],
    languages: ['Python'],
    effortMinutes: 15,
    remediation: 'Keep verify=True or pass the path to a trusted CA bundle file.',
    evidenceRequirement: 'Python file, line number, and requests call with verify=False.',
    sampleFilePath: 'app/http_client.py',
    positiveExamples: ['resp = requests.get("https://api.partner.io/data", verify=False, timeout=10)'],
    negativeExamples: ['resp = requests.get("https://api.partner.io/data", verify=True, timeout=10)'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\brequests\.(?:get|post|put|delete|patch|head|request)\s*\([^)]*verify\s*=\s*False/.test(t)),
  }),
  cryptoRule({
    id: 'CRY-021',
    title: 'Go TLS verification disabled via InsecureSkipVerify: true',
    description: 'Setting InsecureSkipVerify: true in Go tls.Config bypasses X.509 certificate verification.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-295',
    owasp2025: ['A04:2025'],
    asvs: ['9.2.1'],
    tags: ['tls', 'go', 'mitm'],
    languages: ['Go'],
    effortMinutes: 20,
    remediation: 'Remove InsecureSkipVerify: true and configure RootCAs with trusted certificates.',
    evidenceRequirement: 'Go file, line number, and InsecureSkipVerify: true setting.',
    sampleFilePath: 'pkg/net/client.go',
    positiveExamples: ['tlsCfg := &tls.Config{InsecureSkipVerify: true}'],
    negativeExamples: ['tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bInsecureSkipVerify\s*:\s*true\b/.test(t)),
  }),
  cryptoRule({
    id: 'CRY-022',
    title: 'Cleartext HTTP URL used for external API communication',
    description: 'Communicating with external APIs over unencrypted http:// exposes credentials and payloads in transit.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-319',
    owasp2025: ['A04:2025'],
    asvs: ['9.1.1'],
    tags: ['transport', 'http', 'cleartext'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Go', 'Java'],
    effortMinutes: 10,
    remediation: 'Upgrade all external API endpoints to https:// with TLS 1.2+.',
    evidenceRequirement: 'File path, line number, and external http:// URL in network call.',
    sampleFilePath: 'src/apiClient.ts',
    positiveExamples: ['const res = await fetch("http://api.payments.prod.internal/v1/charge");'],
    negativeExamples: ['const res = await fetch("https://api.payments.prod.internal/v1/charge");'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:fetch|axios\.\w+|requests\.\w+|http\.Get)\s*\(\s*['"]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.com)/i.test(
            t
          )
      ),
  }),
  cryptoRule({
    id: 'CRY-023',
    title: 'CSRF protection explicitly disabled on web endpoint or security config',
    description: 'Explicitly disabling CSRF protection (@csrf_exempt, csrf: false, csrf().disable()) leaves state-changing routes vulnerable to cross-site request forgery.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-352',
    owasp2025: ['A01:2025'],
    asvs: ['4.2.2'],
    tags: ['csrf', 'web'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java'],
    effortMinutes: 25,
    remediation: 'Enable CSRF token validation or enforce strict Origin/SameSite verification on state-changing routes.',
    evidenceRequirement: 'File path, line number, and CSRF disable directive.',
    sampleFilePath: 'src/securityConfig.java',
    positiveExamples: ['http.csrf().disable().authorizeRequests().anyRequest().authenticated();'],
    negativeExamples: ['http.csrf(Customizer.withDefaults()).authorizeRequests().anyRequest().authenticated();'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /@csrf_exempt\b|\.csrf\s*\(\s*\)\s*\.disable\s*\(\)|\bcsrf\s*:\s*false\b|CSRF_ENABLED\s*=\s*False/i.test(t)
      ),
  }),
  cryptoRule({
    id: 'CRY-024',
    title: 'Regular expression susceptible to catastrophic backtracking (ReDoS)',
    description: 'Nested quantifiers like (a+)+ or ([a-zA-Z]+)* can cause exponential CPU consumption on crafted inputs.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-1333',
    owasp2025: ['A05:2025'],
    asvs: ['5.1.4'],
    tags: ['redos', 'regex', 'dos'],
    languages: ['TypeScript', 'JavaScript', 'Python'],
    effortMinutes: 25,
    remediation: 'Refactor regex to linear-time patterns without nested or overlapping quantifiers.',
    evidenceRequirement: 'File path, line number, and regex with nested quantifiers.',
    sampleFilePath: 'src/validators.ts',
    positiveExamples: ['const emailCheck = /^([a-zA-Z0-9]+)+@example\\.com$/;'],
    negativeExamples: ['const emailCheck = /^[a-zA-Z0-9]+@example\\.com$/;'],
    evaluate: (ctx) => scanLines(ctx, hasReDoSRegexPattern),
  }),
  cryptoRule({
    id: 'CRY-025',
    title: 'HTTP security headers explicitly disabled in Helmet / middleware configuration',
    description: 'Disabling Content-Security-Policy or X-Frame-Options/frameguard weakens browser defense-in-depth against XSS and clickjacking.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-693',
    owasp2025: ['A02:2025'],
    asvs: ['14.4.3'],
    tags: ['headers', 'csp', 'helmet'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Keep Content-Security-Policy and frameguard enabled with explicit directives.',
    evidenceRequirement: 'File path, line number, and disabled Helmet security header option.',
    sampleFilePath: 'src/headers.ts',
    positiveExamples: ['app.use(helmet({ contentSecurityPolicy: false, frameguard: false }));'],
    negativeExamples: ['app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["\'self\'"] } } }));'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bhelmet\s*\([^)]*(?:contentSecurityPolicy\s*:\s*false|frameguard\s*:\s*false|xssFilter\s*:\s*false)/.test(t)),
  }),
];

export const AUTH_CRYPTO_HOTSPOTS_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood Auth, Crypto & Transport Hotspots RulePack (25 Rules)', AUTH_CRYPTO_HOTSPOTS_SPECS),
  specs: AUTH_CRYPTO_HOTSPOTS_SPECS,
};
