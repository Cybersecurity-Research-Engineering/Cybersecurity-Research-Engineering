const fs = require("node:fs");
const crypto = require("node:crypto");
const path = require("node:path");
const Ajv2020 = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

const root = path.resolve(__dirname, "../..");
const schemaDir = path.join(root, "v1");
const validDir = path.join(root, "fixtures", "valid");
const invalidDir = path.join(root, "fixtures", "invalid");
const ajv = new Ajv2020({allErrors: true, strict: true});
addFormats(ajv);

let failures = 0;

// Validate the JCS vector corpus itself. This checks fixture integrity and
// digest expectations; it is not a JCS canonicalizer conformance test.
const jcsVectors = JSON.parse(fs.readFileSync(
  path.join(root, "compat", "jcs-vectors.v1.json"), "utf8"
));
if (jcsVectors.canonicalization !== "RFC8785" ||
    !Array.isArray(jcsVectors.positive) ||
    !Array.isArray(jcsVectors.negative)) {
  console.error("Malformed JCS vector corpus envelope");
  failures++;
}
for (const vector of jcsVectors.positive || []) {
  try {
    JSON.parse(vector.input);
    JSON.parse(vector.canonical);
    const digest = crypto.createHash("sha256")
      .update(Buffer.from(vector.canonical, "utf8")).digest("hex");
    if (digest !== vector.sha256) {
      console.error("JCS vector digest mismatch:", vector.id);
      failures++;
    }
  } catch (error) {
    console.error("Invalid positive JCS vector:", vector.id, error.message);
    failures++;
  }
}
const validatorsByFile = {};
for (const file of fs.readdirSync(schemaDir).filter((x) => x.endsWith(".schema.json")).sort()) {
  const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, file), "utf8"));
  const validator = ajv.compile(schema);
  validatorsByFile[file] = validator;
  const fixture = file.replace(".schema.json", ".json");
  const valid = JSON.parse(fs.readFileSync(path.join(validDir, fixture), "utf8"));
  const invalid = JSON.parse(fs.readFileSync(path.join(invalidDir, fixture), "utf8"));
  if (!validator(valid)) {
    console.error("VALID fixture rejected:", fixture, validator.errors);
    failures++;
  }
  if (validator(invalid)) {
    console.error("INVALID fixture accepted:", fixture);
    failures++;
  }
}

const reportPaths = process.argv.slice(2);
const schemaByField = {
  assets: "asset.schema.json",
  findings: "finding.schema.json",
  evidence: "evidence.schema.json"
};
for (const reportPath of reportPaths) {
  const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  const bundles = [];
  if (report.tool === "SupplyChainHunter" &&
      ["assets", "findings", "evidence"].every((key) => Array.isArray(report[key]))) bundles.push(report);
  if (report.contracts && typeof report.contracts === "object") bundles.push(report.contracts);
  if (!bundles.length) {
    console.error("No shared contract bundle in report:", reportPath);
    failures++;
    continue;
  }
  for (const bundle of bundles) {
    const payloads = new Map((bundle.evidence_payloads || []).map((item) => [item.evidence_id, item.content]));
    for (const evidence of bundle.evidence || []) {
      const payload = payloads.get(evidence.evidence_id);
      if (typeof payload !== "string") {
        console.error("Missing evidence payload:", reportPath, evidence.evidence_id);
        failures++;
        continue;
      }
      const digest = crypto.createHash("sha256").update(Buffer.from(payload, "utf8")).digest("hex");
      if (digest !== evidence.sha256 || Buffer.byteLength(payload, "utf8") !== evidence.size_bytes) {
        console.error("Evidence digest mismatch:", reportPath, evidence.evidence_id);
        failures++;
      }
    }
    for (const [field, schemaFile] of Object.entries(schemaByField)) {
      const validate = validatorsByFile[schemaFile];
      for (const [index, record] of bundle[field].entries()) {
        if (!validate(record)) {
          console.error("Generated record rejected:", reportPath, field, index, validate.errors);
          failures++;
        }
      }
    }
  }
}
if (failures) process.exit(1);
console.log("Node/Ajv: fixtures and generated tool reports passed shared-contract validation.");

