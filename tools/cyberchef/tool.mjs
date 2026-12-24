import fs from "node:fs";
import path from "node:path";
import { bake } from "cyberchef";

const MAX_HARD = 20 * 1024 * 1024;

function writeOutput(text) {
  try {
    fs.mkdirSync("/output", { recursive: true });
    fs.writeFileSync("/output/output.txt", text, "utf8");
  } catch (e) {}
}

function emit(obj, code = 0) {
  const s = JSON.stringify(obj, null, 1);
  try {
    fs.mkdirSync("/output", { recursive: true });
    fs.writeFileSync("/output/result.json", s, "utf8");
  } catch (e) {}
  console.log(s);
  process.exit(code);
}

function pyReprToJson(input) {
  // Convert Python-repr-like recipes (single quotes, True/False/None) into JSON.
  let out = "";
  const n = input.length;
  let i = 0;
  const isWord = (c) => /[A-Za-z0-9_]/.test(c || "");
  const escapeMap = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "\\": "\\", "'": "'", '"': '"', "/": "/" };
  while (i < n) {
    const ch = input[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      let content = "";
      let closed = false;
      while (i < n) {
        const c = input[i];
        if (c === "\\" && i + 1 < n) {
          const nxt = input[i + 1];
          if (nxt === "u" && i + 5 < n && /^[0-9a-fA-F]{4}$/.test(input.slice(i + 2, i + 6))) {
            content += String.fromCharCode(parseInt(input.slice(i + 2, i + 6), 16));
            i += 6;
            continue;
          }
          if (Object.prototype.hasOwnProperty.call(escapeMap, nxt)) {
            content += escapeMap[nxt];
            i += 2;
            continue;
          }
          content += nxt;
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        content += c;
        i += 1;
      }
      if (!closed) throw new Error("unterminated string in recipe");
      out += JSON.stringify(content);
      continue;
    }
    let replaced = false;
    for (const [word, repl] of [["True", "true"], ["False", "false"], ["None", "null"]]) {
      if (input.startsWith(word, i) && !isWord(input[i - 1]) && !isWord(input[i + word.length])) {
        out += repl;
        i += word.length;
        replaced = true;
        break;
      }
    }
    if (replaced) continue;
    out += ch;
    i += 1;
  }
  return out;
}

function parseRecipe(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    throw new Error("recipe parameter is required");
  }
  if (typeof raw !== "string") return raw;
  const s = raw.trim();
  try {
    return JSON.parse(s);
  } catch (e) {
    // Allow a single operation name (CyberChef Node API accepts operation names)
    if (!s.startsWith("[") && !s.startsWith("{")) return s;
    // Try tolerant Python-repr conversion (single-quoted strings, True/False/None)
    try {
      const normalized = pyReprToJson(s);
      return JSON.parse(normalized);
    } catch (e2) {
      throw new Error("recipe is not valid JSON: " + e.message + " (use double quotes and lowercase true/false)");
    }
  }
}

function recipeSummary(recipe) {
  if (Array.isArray(recipe)) {
    return recipe.map((r) => (r && typeof r === "object" ? r.op || "?" : String(r))).slice(0, 20);
  }
  if (recipe && typeof recipe === "object") return [recipe.op || "?"];
  return [String(recipe)];
}

function dishToString(out) {
  if (out === null || out === undefined) return "";
  if (typeof out === "string") return out;
  if (Buffer.isBuffer(out)) return out.toString("utf8");
  if (typeof out === "object") {
    if (typeof out.get === "function") {
      try {
        const v = out.get();
        if (typeof v === "string") return v;
        if (Buffer.isBuffer(v)) return v.toString("utf8");
        if (v !== undefined && v !== null) return String(v);
      } catch (e) {}
    }
    if (typeof out.toString === "function") {
      try {
        const v = out.toString();
        if (typeof v === "string" && v !== "[object Object]") return v;
      } catch (e) {}
      try {
        const v = out.toString("string");
        if (typeof v === "string") return v;
      } catch (e) {}
    }
    try {
      const v = out.valueOf();
      if (typeof v === "string") return v;
      if (Buffer.isBuffer(v)) return v.toString("utf8");
    } catch (e) {}
  }
  return String(out);
}

async function main() {
  const params = JSON.parse(process.env.TOOL_PARAMS_JSON || "{}");
  const inputs = JSON.parse(process.env.TOOL_INPUTS_JSON || "[]");
  let recipe;
  try {
    recipe = parseRecipe(params.recipe);
  } catch (e) {
    emit({ error: String(e.message || e) }, 1);
  }
  let maxBytes = Number(params.max_bytes || 5 * 1024 * 1024);
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) maxBytes = 5 * 1024 * 1024;
  maxBytes = Math.min(Math.floor(maxBytes), MAX_HARD);

  let input = "";
  let source = "input_text";
  let truncated = false;
  if (params.input_text !== undefined && params.input_text !== null && String(params.input_text) !== "") {
    input = String(params.input_text);
    source = "input_text";
  } else if (inputs.length > 0) {
    const p = inputs[0];
    source = p;
    try {
      const st = fs.statSync(p);
      const fd = fs.openSync(p, "r");
      const buf = Buffer.alloc(Math.min(st.size, maxBytes));
      fs.readSync(fd, buf, 0, buf.length, 0);
      fs.closeSync(fd);
      truncated = st.size > maxBytes;
      input = buf.toString("utf8");
    } catch (e) {
      emit({ error: "failed to read input: " + String(e.message || e) }, 1);
    }
  }

  const t0 = Date.now();
  try {
    const out = await bake(input, recipe);
    const text = dishToString(out);
    writeOutput(text);
    emit({
      status: "ok",
      recipe_ops: recipeSummary(recipe),
      input_source: source,
      input_bytes: Buffer.byteLength(input, "utf8"),
      input_truncated: truncated,
      output_bytes: Buffer.byteLength(text, "utf8"),
      elapsed_ms: Date.now() - t0,
      output_path: "/output/output.txt",
      preview: text.slice(0, 2000),
    }, 0);
  } catch (e) {
    emit({
      status: "error",
      error: String((e && e.message) || e),
      recipe_ops: recipeSummary(recipe),
      input_source: source,
    }, 1);
  }
}

main();
