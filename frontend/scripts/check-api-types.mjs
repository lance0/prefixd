import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const FRONTEND = fileURLToPath(new URL("..", import.meta.url));
const specPath = process.argv[2];
if (!specPath) {
  console.error("usage: node scripts/check-api-types.mjs <openapi.json>");
  process.exit(2);
}
const doc = JSON.parse(readFileSync(specPath, "utf8"));
const schemas = doc.components?.schemas ?? {};
const errors = [];
const aliases = {
  OperatorResponse: "LoginResponse", Stats: "GlobalStats", ScrubberDiversion: "Diversion",
  ScrubberState: "ProfileState", ScrubberReturnLeg: "ReturnLeg", DiversionMatch: "FlowSpecNlri",
  DiversionRule: "GuardedRule", DiversionRequest: "CreateDiversion", WithdrawalPending: "WithdrawalPendingResponse",
  BlackholeRoute: "BlackholeRouteResponse", Mitigation: "MitigationResponse", Event: "ListedEvent",
  Attack: "AttackView", MitigationsResponse: "MitigationsListResponse", EventsResponse: "EventsListResponse",
  ObservedTotals: "TotalsResponse", ObservedVersion: "PlaybookTotals", AuditEntry: "AuditListEntry",
  AuditResponse: "AuditListResponse", ConfigPlaybook: "Playbook", ConfigCustomer: "Customer",
  ConfigService: "Service", ConfigAsset: "Asset", AlertingDestination: "DestinationConfig",
  AlertingConfigResponse: "ConfigAlertingResponse", CorrelationConfigResponse: "ConfigCorrelationResponse",
  CreatedApiToken: "CreatedToken", NewApiToken: "NewToken", SignalGroupsResponse: "SignalGroupsListResponse",
  DetectorWatch: "WatchDetail", HeartbeatLiveness: "WatchLiveness", HeartbeatTraffic: "WatchTraffic",
  ControllerBuildIdentity: "BuildIdentity", ControllerBuildChannel: "BuildChannel",
  VpnScopeIdentity: "VpnFlowSpecIdentity", LocalFlowSpecRule: "FlowSpecRule",
  CreateFlowSpecRequest: "CreateMitigationRequest", CreateBlackholeRequest: "CreateMitigationRequest",
  ProtectionLossImpact: "Impact", ProtectionLossRefusal: "ProtectionReview", ProtectionLossDelta: "Delta",
  ProtectionLossCustomer: "Sample", ObserveSwitchReport: "SwitchReport", ObserveSwitchTakeover: "Takeover",
  CachedCorroboratorSignal: "CorroboratingSignal", PreviewAttempt: "Attempt",
};
const noSchema = {
  "dashboard-only model": [
    "JsonValue", "WithdrawalTargetState", "WithdrawalRead", "WithdrawalResult", "EventDirection",
    "ReloadConfigOptions", "ReloadStatus", "AddSafelistOptions", "BulkWithdrawEvent", "EventQuery",
    "AuditQuery", "UpdatePlaybooksOptions", "Operator", "ConnectionState",
  ],
  "parsed from untyped settings": ["VpnScopePolicies", "VpnScopePolicy"],
  "nested in a mapped type or schema": ["AuditDetails"],
  "API schema is untyped": ["IpHistoryEvent"],
};
const transformed = new Set(["BulkWithdrawResult", "BulkWithdrawResponse"]);
const fieldExceptions = {
  "dashboard computes it": ["HealthResponse.bgp_session_up"],
  "accepts later values": [
    "AlertingDestination.events", "AlertingConfigResponse.events",
    "UpdateAlertingRequest.events", "RouterSessionsHealth.admin_state",
    "AttackEvent.action",
  ],
};
function collectSchemas(schema, into) {
  if (!schema) return;
  if (schema.$ref) {
    const name = schema.$ref.split("/").pop();
    if (!into.has(name) && schemas[name]) {
      into.add(name);
      collectSchemas(schemas[name], into);
    }
  }
  for (const key of ["oneOf", "anyOf", "allOf"]) for (const item of schema[key] ?? []) collectSchemas(item, into);
  for (const value of Object.values(schema.properties ?? {})) collectSchemas(value, into);
  if (schema.items) collectSchemas(schema.items, into);
  if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
    collectSchemas(schema.additionalProperties, into);
  }
}
const requestSchemas = new Set();
const responseSchemas = new Set();
for (const pathItem of Object.values(doc.paths ?? {})) {
  for (const operation of Object.values(pathItem)) {
    for (const media of Object.values(operation.requestBody?.content ?? {})) collectSchemas(media.schema, requestSchemas);
    for (const response of Object.values(operation.responses ?? {})) {
      for (const media of Object.values(response.content ?? {})) collectSchemas(media.schema, responseSchemas);
    }
  }
}

const unionTs = (parts) => !parts.length ? "never" : parts.length === 1 ? parts[0] : `(${parts.join(" | ")})`;
function schemaTs(schema, owner, requestMode) {
  if (!schema) return "any";
  if (schema.$ref) return schema.$ref.split("/").pop();
  if ("const" in schema) return schema.const === null ? "never" : JSON.stringify(schema.const);
  if (schema.enum) return unionTs(schema.enum.filter((v) => v !== null).map((v) => JSON.stringify(v)));
  const union = schema.oneOf ?? schema.anyOf;
  if (union) return unionTs(union.map((item) => schemaTs(item, owner, requestMode)));
  if (schema.allOf) return schema.allOf.map((item) => schemaTs(item, owner, requestMode)).join(" & ") || "any";
  const types = (Array.isArray(schema.type) ? schema.type : [schema.type]).filter((t) => t && t !== "null");
  if (types.length > 1) return unionTs(types.map((t) => schemaTs({ ...schema, type: t }, owner, requestMode)));
  const type = types[0];
  if (type === "array") return `Array<${schemaTs(schema.items, owner, requestMode)}>`;
  if (type === "object" || schema.properties || schema.additionalProperties) {
    const ignored = schemaIgnoredFields.get(owner);
    const required = new Set(schema.required ?? []);
    const props = Object.entries(schema.properties ?? {}).map(([key, value]) =>
      `${JSON.stringify(key)}${requestMode && !required.has(key) ? "?" : ""}: ${
        ignored?.has(key) ? "any" : schemaTs(value, owner, requestMode)}`);
    const object = props.length ? `{ ${props.join("; ")} }` : "";
    const extra = typeof schema.additionalProperties === "object" && schema.additionalProperties
      ? `Record<string, ${schemaTs(schema.additionalProperties, owner, requestMode)}>`
      : schema.additionalProperties === true ? "Record<string, any>" : "";
    return object && extra ? `(${object} & ${extra})` : object || extra || "any";
  }
  return type === "string" ? "string" : ["integer", "number"].includes(type) ? "number"
    : type === "boolean" ? "boolean" : type === "null" ? "never" : "any";
}

const sourceFiles = ["lib/api.ts", "lib/auth.ts", "hooks/use-websocket-types.ts"];
function exportedTypes() {
  return sourceFiles.flatMap((file) => {
    const source = readFileSync(join(FRONTEND, file), "utf8");
    return [...source.matchAll(/^export\s+(?:interface|type)\s+([A-Za-z_$][\w$]*)/gm)]
      .map((match) => ({ file, name: match[1] }));
  });
}
const types = exportedTypes();
const noSchemaTypes = new Set(Object.values(noSchema).flat());
const exportedNames = new Set(types.map((type) => type.name));
const schemaIgnoredFields = new Map();
const schemaFor = (name) => aliases[name] ?? (schemas[name] ? name : null);
function hasProperty(schema, field) {
  if (!schema) return false;
  if (schema.properties && field in schema.properties) return true;
  return [...(schema.oneOf ?? []), ...(schema.anyOf ?? []), ...(schema.allOf ?? [])]
    .some((variant) => hasProperty(variant, field));
}
const compared = [];
for (const type of types) {
  if (noSchemaTypes.has(type.name) || transformed.has(type.name)) {
    if (noSchemaTypes.has(type.name) && (aliases[type.name] || schemas[type.name])) {
      errors.push(`no longer needs no-schema entry: ${type.name}`);
    }
    continue;
  }
  const schema = schemaFor(type.name);
  if (!schema) errors.push(`${type.file} type ${type.name} maps to no API schema`);
  else if (!schemas[schema]) errors.push(`${type.file} type ${type.name} maps to missing schema ${schema}`);
  else compared.push({ ...type, schema });
}
for (const name of Object.keys(aliases)) {
  if (!exportedNames.has(name)) errors.push(`stale alias: ${name}`);
}
for (const name of [...noSchemaTypes, ...transformed]) {
  if (!exportedNames.has(name)) errors.push(`stale no-schema entry: ${name}`);
}
const ignoredFields = new Map();
for (const [reason, entries] of Object.entries(fieldExceptions)) {
  for (const entry of entries) {
    const [name, field] = entry.split(".");
    if (!exportedNames.has(name) && !schemas[name]) {
      errors.push(`stale field exception: ${entry}`);
      continue;
    }
    const schema = schemaFor(name);
    const present = Boolean(schema && hasProperty(schemas[schema], field));
    if (reason === "dashboard computes it" && !present) {
      ignoredFields.set(name, [...(ignoredFields.get(name) ?? []), field]);
    } else if (reason !== "dashboard computes it" && present) {
      schemaIgnoredFields.set(schema, new Set([...(schemaIgnoredFields.get(schema) ?? []), field]));
    } else {
      errors.push(`no longer needs field exception: ${entry}`);
    }
  }
}

const apiSource = Object.entries(schemas)
  .map(([name, schema]) => `export type ${name} = ${schemaTs(schema, name, false)};`).join("\n");
const requestApiSource = Object.entries(schemas)
  .map(([name, schema]) => `export type ${name} = ${schemaTs(schema, name, true)};`).join("\n");
const dashboardType = (type) => {
  const fields = ignoredFields.get(type.name);
  return fields ? `Omit<${type.name}, ${fields.map((field) => JSON.stringify(field)).join(" | ")}>` : type.name;
};
const imports = sourceFiles.flatMap((file) => {
  const names = compared.flatMap((type) => type.file === file ? [type.name] : []);
  return names.length ? [`import type { ${names.join(", ")} } from "../${file.replace(/\.ts$/, "")}";`] : [];
});
const checkLines = [
  'import type * as Api from "./api-types";', 'import type * as RequestApi from "./api-request-types";', ...imports,
  "type Clean<T> = T extends null | undefined ? never",
  "  : T extends readonly (infer U)[] ? Clean<U>[]",
  "  : T extends object ? { [K in keyof T]: Clean<T[K]> } : T;",
  "type Optional<T> = T extends readonly (infer U)[] ? Optional<U>[]",
  "  : T extends object ? { [K in keyof T]?: Optional<T[K]> } : T;",
];
const lineNames = new Map();
for (const type of compared) {
  const dashboard = dashboardType(type);
  const request = requestSchemas.has(type.schema);
  const response = responseSchemas.has(type.schema);
  if (!request || response) {
    lineNames.set(checkLines.length + 1, `${type.name} API -> dashboard`);
    checkLines.push(`const ${type.name}_ApiToDashboard: Clean<${dashboard}> = null! as Clean<Api.${type.schema}>;`);
  }
  const target = request ? `Clean<RequestApi.${type.schema}>` : `Optional<Clean<Api.${type.schema}>>`;
  lineNames.set(checkLines.length + 1, `${type.name} dashboard -> API`);
  checkLines.push(`const ${type.name}_DashboardToApi: ${target} = null! as Clean<${dashboard}>;`);
}

if (!errors.length) {
  const tempDir = mkdtempSync(join(FRONTEND, ".api-types-"));
  try {
    writeFileSync(join(tempDir, "api-types.ts"), `${apiSource}\n`);
    writeFileSync(join(tempDir, "api-request-types.ts"), `${requestApiSource}\n`);
    writeFileSync(join(tempDir, "dashboard-types-check.ts"), `${checkLines.join("\n")}\n`);
    const configFile = join(tempDir, "tsconfig.json");
    writeFileSync(configFile, JSON.stringify({
      extends: "../tsconfig.json",
      compilerOptions: { paths: { "@/*": ["../*"] }, incremental: false, noEmit: true },
      include: [],
      files: ["./dashboard-types-check.ts"],
    }));
    const result = spawnSync(join(FRONTEND, "node_modules/.bin/tsc"), ["--noEmit", "--project", configFile], {
      cwd: FRONTEND, encoding: "utf8",
    });
    if (result.error) errors.push(`could not run tsc: ${result.error.message}`);
    else if (result.status !== 0) {
      const output = `${result.stdout ?? ""}${result.stderr ?? ""}`.trim()
        .replaceAll(`${tempDir}/`, "").replaceAll(/\.api-types-[^/]+\//g, "")
        .replaceAll(/dashboard-types-check\.ts\((\d+),(\d+)\)/g, (_, line, column) =>
          `${lineNames.get(Number(line)) ?? "header"} (line ${line}, col ${column})`);
      errors.push(output || `tsc exited with status ${result.status}`);
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

function callArguments(source, start) {
  let depth = 1, quote = null, index = start;
  for (; index < source.length && depth > 0; index++) {
    const char = source[index];
    if (quote) { if (char === "\\") index++; else if (char === quote) quote = null; }
    else if (char === '"' || char === "'" || char === "`") quote = char;
    else if (char === "(") depth++;
    else if (char === ")") depth--;
  }
  return source.slice(start, index - 1);
}
function routeCallInfo(source, match, start) {
  const args = callArguments(source, start);
  const raw = args.match(/\/v1\/[^`"'\s?]*/)?.[0];
  if (!raw) return null;
  let route = "";
  for (let index = 0; index < raw.length; index++) {
    if (raw[index] === "$" && raw[index + 1] === "{") {
      if (raw[index - 1] !== "/") break;
      route += "{}";
      index = raw.indexOf("}", index + 2);
    } else route += raw[index];
  }
  let method = args.match(/method:\s*["'](\w+)["']/i)?.[1]?.toUpperCase();
  if (!method && /\binit\b/.test(args)) {
    const prefix = source.slice(0, match.index);
    method = prefix.match(/const init[^=]*=\s*\{\s*method:\s*["'](\w+)["']/i)?.[1]?.toUpperCase();
  }
  return { method: method ?? (match[1] === "previewAdmission" ? "POST" : "GET"), route };
}
function routeCalls(file) {
  const source = readFileSync(join(FRONTEND, "lib", file), "utf8");
  const pattern = /\b(fetchApi|fetchWithdrawalResponse|previewAdmission|fetch)\s*(?:<[^()]*>)?\s*\(/g;
  return [...source.matchAll(pattern)].flatMap((match) => {
    const call = routeCallInfo(source, match, match.index + match[0].length);
    return call ? [call] : [];
  });
}
const paths = new Map(Object.entries(doc.paths ?? {}).map(([path, value]) => [
  path.replaceAll(/\{[^}]+\}/g, "{}"), value,
]));
const calls = ["api.ts", "auth.ts"].flatMap((file) => routeCalls(file).map((call) => ({ file, ...call })));
for (const { file, method, route } of calls) {
  const path = paths.get(route);
  if (!path) errors.push(`${file}: ${method} ${route} is not in the API description`);
  else if (!path[method.toLowerCase()]) errors.push(`${file}: ${method} ${route} method is not in the API description`);
}
if (errors.length) {
  console.error(`API type drift:\n${errors.join("\n")}`);
  process.exit(1);
}
console.log(`API types match the description (${compared.length} types, ${calls.length} calls)`);
