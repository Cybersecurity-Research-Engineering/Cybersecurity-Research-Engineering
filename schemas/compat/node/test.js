const fs = require("node:fs");
const crypto = require("node:crypto");
const path = require("node:path");
const Ajv2020 = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

async function main() {
const canonicalizeModule = await import("canonicalize");
const canonicalize = typeof canonicalizeModule.default === "function"
  ? canonicalizeModule.default
  : canonicalizeModule.default?.default || canonicalizeModule.canonicalize;
if (typeof canonicalize !== "function") {
  throw new TypeError("canonicalize package did not expose a canonicalization function");
}
const root = path.resolve(__dirname, "../..");
const schemaDir = path.join(root, "v1");
const validDir = path.join(root, "fixtures", "valid");
const invalidDir = path.join(root, "fixtures", "invalid");
const ajv = new Ajv2020({allErrors: true, strict: true});
addFormats(ajv);

let failures = 0;

// Scan the JSON grammar before JSON.parse so duplicate decoded member names
// are rejected rather than silently overwritten by the JavaScript parser.
function parseStrictJson(source) {
  let index = 0;
  function whitespace() {
    while (index < source.length && /[\u0009\u000a\u000d\u0020]/.test(source[index])) index++;
  }
  function stringToken() {
    const start = index;
    if (source[index] !== '"') throw new SyntaxError("expected JSON string");
    index++;
    while (index < source.length) {
      const code = source.charCodeAt(index);
      if (code === 0x22) {
        index++;
        return JSON.parse(source.slice(start, index));
      }
      if (code < 0x20) throw new SyntaxError("unescaped control character");
      if (code === 0x5c) {
        index++;
        if (index >= source.length) throw new SyntaxError("unterminated escape");
        const escaped = source[index];
        if (escaped === "u") {
          const hex = source.slice(index + 1, index + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new SyntaxError("invalid Unicode escape");
          index += 5;
        } else if ('"\\/bfnrt'.includes(escaped)) {
          index++;
        } else {
          throw new SyntaxError("invalid JSON escape");
        }
        continue;
      }
      index++;
    }
    throw new SyntaxError("unterminated JSON string");
  }
  function value() {
    whitespace();
    const char = source[index];
    if (char === '"') { stringToken(); return; }
    if (char === "{") {
      index++;
      whitespace();
      const keys = new Set();
      if (source[index] === "}") { index++; return; }
      while (true) {
        whitespace();
        const key = stringToken();
        if (keys.has(key)) throw new SyntaxError("duplicate JSON object member: " + key);
        keys.add(key);
        whitespace();
        if (source[index++] !== ":") throw new SyntaxError("expected colon");
        value();
        whitespace();
        const separator = source[index++];
        if (separator === "}") return;
        if (separator !== ",") throw new SyntaxError("expected comma or object end");
      }
    }
    if (char === "[") {
      index++;
      whitespace();
      if (source[index] === "]") { index++; return; }
      while (true) {
        value();
        whitespace();
        const separator = source[index++];
        if (separator === "]") return;
        if (separator !== ",") throw new SyntaxError("expected comma or array end");
      }
    }
    const number = source.slice(index).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
    if (number) {
      const token = number[0];
      if (!/[.eE]/.test(token)) {
        const integer = BigInt(token);
        if (integer > BigInt(Number.MAX_SAFE_INTEGER) ||
            integer < BigInt(Number.MIN_SAFE_INTEGER)) {
          throw new SyntaxError("integer is outside the I-JSON safe integer range");
        }
      }
      index += token.length;
      return;
    }
    for (const literal of ["true", "false", "null"]) {
      if (source.startsWith(literal, index)) { index += literal.length; return; }
    }
    throw new SyntaxError("invalid JSON value at offset " + index);
  }
  value();
  whitespace();
  if (index !== source.length) throw new SyntaxError("trailing data after JSON value");
  const parsed = JSON.parse(source);
  function rejectSurrogates(item) {
    if (typeof item === "string") {
      for (let i = 0; i < item.length; i++) {
        const code = item.charCodeAt(i);
        if (code >= 0xd800 && code <= 0xdfff) {
          if (code <= 0xdbff && i + 1 < item.length) {
            const next = item.charCodeAt(i + 1);
            if (next >= 0xdc00 && next <= 0xdfff) { i++; continue; }
          }
          throw new SyntaxError("lone Unicode surrogate is not valid JCS input");
        }
      }
    } else if (Array.isArray(item)) {
      item.forEach(rejectSurrogates);
    } else if (item && typeof item === "object") {
      Object.entries(item).forEach(([key, child]) => {
        rejectSurrogates(key);
        rejectSurrogates(child);
      });
    }
  }
  rejectSurrogates(parsed);
  function rejectNonFinite(item) {
    if (typeof item === "number" && !Number.isFinite(item)) throw new SyntaxError("non-finite JSON number");
    if (Array.isArray(item)) item.forEach(rejectNonFinite);
    else if (item && typeof item === "object") Object.values(item).forEach(rejectNonFinite);
  }
  rejectNonFinite(parsed);
  return parsed;
}
function readUtf8(pathname) {
  return new TextDecoder("utf-8", {fatal: true}).decode(fs.readFileSync(pathname));
}
function assert(condition, message) {
  if (!condition) { console.error(message); failures++; }
}

const jcsVectors = JSON.parse(readUtf8(path.join(root, "compat", "jcs-vectors.v1.json")));
assert(jcsVectors.canonicalization === "RFC8785", "Unexpected JCS canonicalization identifier");
for (const vector of jcsVectors.positive || []) {
  try {
    const parsed = parseStrictJson(vector.input);
    const actual = canonicalize(parsed);
    assert(actual === vector.canonical, "JCS canonical bytes mismatch: " + vector.id);
    const digest = crypto.createHash("sha256").update(Buffer.from(actual, "utf8")).digest("hex");
    assert(digest === vector.sha256, "JCS SHA-256 mismatch: " + vector.id);
  } catch (error) {
    console.error("JCS positive vector failed:", vector.id, error.message);
    failures++;
  }
}
for (const vector of jcsVectors.negative || []) {
  try {
    parseStrictJson(vector.input);
    console.error("JCS negative vector was accepted:", vector.id);
    failures++;
  } catch (_) { /* Expected rejection before canonicalization or hashing. */ }
}
assert((() => { try { new TextDecoder("utf-8", {fatal: true}).decode(Buffer.from([0xff])); return false; } catch (_) { return true; } })(), "Invalid UTF-8 bytes were not rejected");
for (const raw of ['{"n":9007199254740992}', '{"n":-9007199254740992}']) {
  try { parseStrictJson(raw); console.error("Unsafe integer was accepted:", raw); failures++; }
  catch (_) { /* Expected I-JSON safe-integer rejection. */ }
}

const validatorsByFile = {};
for (const file of fs.readdirSync(schemaDir).filter((x) => x.endsWith(".schema.json")).sort()) {
  const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, file), "utf8"));
  const validator = ajv.compile(schema);
  validatorsByFile[file] = validator;
  const fixture = file.replace(".schema.json", ".json");
  const valid = JSON.parse(fs.readFileSync(path.join(validDir, fixture), "utf8"));
  const invalid = JSON.parse(fs.readFileSync(path.join(invalidDir, fixture), "utf8"));
  if (!validator(valid)) { console.error("VALID fixture rejected:", fixture, validator.errors); failures++; }
  if (validator(invalid)) { console.error("INVALID fixture accepted:", fixture); failures++; }
}

const reportPaths = process.argv.slice(2);
const schemaByField = {assets: "asset.schema.json", findings: "finding.schema.json", evidence: "evidence.schema.json"};
for (const reportPath of reportPaths) {
  const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  const bundles = [];
  if (report.tool === "SupplyChainHunter" &&
      ["assets", "findings", "evidence"].every((key) => Array.isArray(report[key]))) bundles.push(report);
  if (report.contracts && typeof report.contracts === "object") bundles.push(report.contracts);
  if (!bundles.length) { console.error("No shared contract bundle in report:", reportPath); failures++; continue; }
  for (const bundle of bundles) {
    const payloads = new Map((bundle.evidence_payloads || []).map((item) => [item.evidence_id, item.content]));
    for (const evidence of bundle.evidence || []) {
      const payload = payloads.get(evidence.evidence_id);
      if (typeof payload !== "string") { console.error("Missing evidence payload:", reportPath, evidence.evidence_id); failures++; continue; }
      const digest = crypto.createHash("sha256").update(Buffer.from(payload, "utf8")).digest("hex");
      if (digest !== evidence.sha256 || Buffer.byteLength(payload, "utf8") !== evidence.size_bytes) {
        console.error("Evidence digest mismatch:", reportPath, evidence.evidence_id); failures++;
      }
    }
    for (const [field, schemaFile] of Object.entries(schemaByField)) {
      const validate = validatorsByFile[schemaFile];
      for (const [index, record] of bundle[field].entries()) {
        if (!validate(record)) { console.error("Generated record rejected:", reportPath, field, index, validate.errors); failures++; }
      }
    }
  }
}
if (failures) process.exit(1);
console.log("Node/Ajv: schema fixtures, reports and RFC 8785 vectors passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
