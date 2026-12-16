/**
 * Which BUILD-CONTEXT paths does a Dockerfile put into the image it builds? Code to cloud, path
 * scoping step 3 (plans/PLAN-code-to-cloud.md): a SAST finding in `services/appsec/src/x.js` is
 * deployed in an image only if that image's Dockerfile brought the file in. PURE.
 *
 * Grammar per the Dockerfile reference — https://docs.docker.com/reference/dockerfile/ :
 *   - parser directive `# escape=` (default `\`) and line continuation by the escape character;
 *   - `#` comment lines; heredocs (`<<EOF`, `<<-EOF`, quoted delimiters) — their bodies are inline
 *     content, not context paths;
 *   - FROM [--platform=…] <image> [AS <name>]; a later FROM may name an earlier stage;
 *   - COPY/ADD [--from=<stage|index|image|context>] [--chown --chmod --link --parents --exclude …]
 *     <src>… <dest>, shell or JSON form. "Source paths are interpreted as relative to the root of the
 *     build context" — a leading `/` is the context root, `..` cannot leave it;
 *   - RUN --mount=type=bind[,source=…][,from=…] — a bind with no `from` mounts the CONTEXT (source
 *     default "."), so compiled output built from it ships even though no COPY names it.
 *
 * Which stages count: the final stage, every stage it is built FROM, and every stage reached through
 * `COPY --from` / `RUN --mount … from=` — transitively. A builder stage's sources ship as build output
 * (a Go binary is its source). Stages nothing reaches do not ship.
 *
 * Deliberately over-, never under-, stating (the error that would hide a deployed finding is the
 * dangerous one):
 *   - a source with a variable (`services/${SVC}`) → the whole context (a shared Dockerfile built per
 *     service by build-arg cannot be resolved here);
 *   - `.dockerignore` is NOT applied;
 *   - an unparseable COPY/ADD/RUN mount → the whole context.
 * Under-stating, documented: `--from=<name>` that is not a stage is an external image OR a named
 * build context (`docker buildx build --build-context name=dir`); the latter's files are not seen.
 * And the image is taken to be the LAST stage: a `--target <earlier stage>` build ships that stage's
 * files instead (qa 2026-12-16 M2 — our own scripts never pass --target).
 */

const STAGE_REF = /^\d+$/;

/** Logical instructions: directives, continuations, comments and heredoc bodies handled. */
export function instructions(text) {
  const raw = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  let escape = '\\';
  // Parser directives: only at the very top, before any instruction, comment or blank line.
  for (const line of raw) {
    const m = /^#\s*(\w+)\s*=\s*(\S+)\s*$/.exec(line);
    if (!m) break;
    if (m[1].toLowerCase() === 'escape' && (m[2] === '`' || m[2] === '\\')) escape = m[2];
  }
  const out = [];
  let buf = '';
  let startLine = 0;
  for (let i = 0; i < raw.length; i++) {
    let line = raw[i];
    if (!buf && /^\s*#/.test(line)) continue; // comment (directives included)
    if (buf && /^\s*#/.test(line)) continue; // comments inside a continuation are dropped by Docker
    if (!buf) startLine = i + 1;
    const trimmed = line.replace(/\s+$/, '');
    if (trimmed.endsWith(escape)) { buf += `${trimmed.slice(0, -1)} `; continue; }
    buf += line;
    if (!buf.trim()) { buf = ''; continue; }
    const ins = { text: buf.trim(), line: startLine };
    buf = '';
    // Heredocs: skip their bodies (each `<<[-]["']?WORD` opens one, closed by WORD alone on a line).
    // `(?<!<)` so a shell here-string (`<<<"x"`) is not read as one; a body is skipped only when its
    // terminator exists — otherwise a stray `<<WORD` would swallow the rest of the file and hide
    // every later COPY (an under-statement).
    const docs = [...ins.text.matchAll(/(?<!<)<<-?\s*(["']?)([A-Za-z_][A-Za-z0-9_]*)\1/g)].map((m) => m[2]);
    let opened = 0;
    for (const word of docs) {
      let j = i + 1;
      while (j < raw.length && raw[j].trim() !== word) j++;
      if (j < raw.length) { i = j; opened++; }
    }
    ins.heredoc = opened > 0;
    out.push(ins);
  }
  return out;
}

/** Split an instruction's arguments: JSON array form, else whitespace with simple quotes. */
function args(rest) {
  const s = rest.trim();
  if (s.startsWith('[')) {
    try { const a = JSON.parse(s); if (Array.isArray(a) && a.every((x) => typeof x === 'string')) return a; } catch { /* fall through */ }
    return null;
  }
  const out = [];
  for (const m of s.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

/** "./a//b/" → "a/b"; "/" or "." → "" (the whole context); null when it would leave the context. */
export function contextPath(src) {
  const segs = String(src).split('/').filter((x) => x && x !== '.');
  if (segs.includes('..')) return null;
  return segs.join('/');
}

const isRemote = (s) => /^(?:https?:\/\/|git@|[a-z]+:\/\/)/i.test(s) || /\.git(?:#.*)?$/.test(s);

/**
 * @returns {{ sources: string[], wholeContext: boolean, stages: number }}
 *   sources: context-relative paths or glob patterns that ship ('' never appears — that is wholeContext)
 */
export function dockerfileCopies(text) {
  const stages = []; // { name, base: index|null, sources: Set, deps: Set, whole: bool }
  for (const ins of instructions(text)) {
    const m = /^(\w+)\s*(.*)$/s.exec(ins.text);
    if (!m) continue;
    const kw = m[1].toUpperCase();
    const rest = m[2];
    if (kw === 'FROM') {
      const f = /^(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(rest);
      const image = f ? f[1].toLowerCase() : '';
      const prior = stages.findIndex((st) => st.name === image);
      const st = { name: f?.[2]?.toLowerCase() || null, base: prior >= 0 ? prior : null, sources: new Set(), deps: new Set(), whole: false };
      // `FROM ${STAGE}` — Docker's own documented answer to "COPY --from cannot take a variable"
      // (buildx: "define a new stage with FROM using ARG"). Which earlier stage it names is a build
      // arg we cannot see, so it depends on ALL of them (qa 2026-12-16 H2a: over-state, never miss).
      if (image.includes('$')) stages.forEach((_, i) => st.deps.add(i));
      stages.push(st);
      continue;
    }
    const st = stages[stages.length - 1];
    if (!st) continue; // instructions before the first FROM (ARG) carry no files

    const stageIndex = (ref) => {
      const r = String(ref).toLowerCase();
      if (STAGE_REF.test(r)) return Number(r) < stages.length - 1 ? Number(r) : -1;
      return stages.slice(0, -1).findIndex((x) => x.name === r);
    };

    if (kw === 'COPY' || kw === 'ADD') {
      const a = args(rest);
      if (!a) { st.whole = true; continue; }
      const flags = [];
      while (a.length && a[0].startsWith('--')) flags.push(a.shift());
      const from = flags.find((x) => /^--from=/i.test(x))?.slice(7);
      if (from) {
        const idx = stageIndex(from);
        if (idx >= 0) st.deps.add(idx);
        continue; // another stage, an external image, or a named context — not this context
      }
      // Heredoc arguments are inline content; any OTHER source on the same line is still a context
      // path (`COPY <<EOT real/file /dst/` ships real/file — qa 2026-12-16 H2b, checked with buildx).
      const all = a.slice(0, -1);
      const srcs = all.filter((x) => !(ins.heredoc && x.startsWith('<<')));
      if (!srcs.length) { if (all.length) continue; st.whole = true; continue; }
      for (const s of srcs) {
        if (kw === 'ADD' && isRemote(s)) continue;
        if (s.includes('$')) { st.whole = true; continue; }
        const p = contextPath(s);
        if (p === null) continue; // Docker rejects paths outside the context
        if (p === '') st.whole = true; else st.sources.add(p);
      }
      continue;
    }

    if (kw === 'RUN') {
      for (const mm of rest.matchAll(/--mount=(\S+)/g)) {
        const opts = Object.fromEntries(mm[1].split(',').map((kv) => { const i = kv.indexOf('='); return i < 0 ? [kv, 'true'] : [kv.slice(0, i), kv.slice(i + 1)]; }));
        if ((opts.type || 'bind') !== 'bind') continue;
        if (opts.from) { const idx = stageIndex(opts.from); if (idx >= 0) st.deps.add(idx); continue; }
        const src = opts.source ?? opts.src ?? '.';
        if (src.includes('$')) { st.whole = true; continue; }
        const p = contextPath(src);
        if (p === null) continue;
        if (p === '') st.whole = true; else st.sources.add(p);
      }
    }
  }

  if (!stages.length) return { sources: [], wholeContext: false, stages: 0 };
  const seen = new Set();
  const todo = [stages.length - 1];
  while (todo.length) {
    const i = todo.pop();
    if (seen.has(i)) continue;
    seen.add(i);
    const st = stages[i];
    if (st.base !== null) todo.push(st.base);
    for (const d of st.deps) todo.push(d);
  }
  const sources = new Set();
  let wholeContext = false;
  for (const i of seen) {
    stages[i].sources.forEach((s) => sources.add(s));
    if (stages[i].whole) wholeContext = true;
  }
  return { sources: wholeContext ? [] : [...sources].sort(), wholeContext, stages: stages.length };
}

/** Go filepath.Match-style glob (`*`, `?`, `[…]`, no `**`) → anchored RegExp over one path. */
function globRegExp(pattern) {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (c === '[') {
      const end = pattern.indexOf(']', i + 1);
      if (end < 0) { re += '\\['; continue; }
      let cls = pattern.slice(i + 1, end).replace(/\\/g, '\\\\');
      if (cls.startsWith('^') || cls.startsWith('!')) cls = `^${cls.slice(1)}`;
      re += `[${cls}]`;
      i = end;
    } else re += c.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

/**
 * Is a context-relative file brought in by these sources? A source names the file itself or a
 * directory above it (a copied directory brings everything under it); a glob may match either.
 */
export function fileInCopies(file, { sources = [], wholeContext = false } = {}) {
  const f = contextPath(file);
  if (f === null || f === '') return false;
  if (wholeContext) return true;
  const ancestors = [];
  const segs = f.split('/');
  for (let i = 1; i <= segs.length; i++) ancestors.push(segs.slice(0, i).join('/'));
  return sources.some((s) => (/[*?[]/.test(s)
    ? ancestors.some((a) => globRegExp(s).test(a))
    : ancestors.includes(s)));
}
