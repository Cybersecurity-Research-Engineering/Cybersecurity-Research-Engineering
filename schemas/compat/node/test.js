const fs = require("node:fs");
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
for (const file of fs.readdirSync(schemaDir).filter((x) => x.endsWith(".schema.json")).sort()) {
  const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, file), "utf8"));
  const validator = ajv.compile(schema);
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
    for (const [field, schemaFile] of Object.entries(schemaByField)) {
      const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, schemaFile), "utf8"));
      const validate = ajv.compile(schema);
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

