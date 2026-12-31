// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The approve page's inline script must at least parse.
//!
//! A syntax error in that script is invisible to every Rust test: the page
//! is a string constant that the daemon serves verbatim, and the browser
//! then silently runs none of it, so every button does nothing. That shipped
//! once (a `const` declared twice in one block). This test hands the script
//! to `node --check` when node is on PATH, which covers CI and most
//! development machines, and skips loudly otherwise.

use std::io::Write;
use std::process::{Command, Stdio};

use shoephone::server::PAGE;

fn inline_script(page: &str) -> &str {
    let start = page.find("<script>").expect("page has a <script> tag") + "<script>".len();
    let end = page[start..]
        .find("</script>")
        .expect("page has a </script> tag")
        + start;
    &page[start..end]
}

#[test]
fn approve_page_script_parses() {
    let script = inline_script(PAGE);
    assert!(
        script.contains("navigator.credentials"),
        "extracted the wrong block from the page"
    );
    let mut child = match Command::new("node")
        .arg("--check")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipping: node is not runnable ({e}); the page script was not parsed");
            return;
        }
    };
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "the approve page's script does not parse:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const NODE_PRELUDE: &str = include_str!("fixtures/node-prelude.js");

/// Runs against every vector in the shared fixture: the page must rebuild the
/// signed bytes, the address text and the counts exactly as the daemon does,
/// and its verification must accept a consistent job and refuse a tampered one.
const NODE_HARNESS: &str = r#"
const assert = require('node:assert/strict');
const sha = async s => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), b => b.toString(16).padStart(2, '0')).join('');
};
const refused = async (job, what) => {
  try { await verifyJob(job); } catch (e) {
    assert.equal(e.message, "the daemon's challenge does not match the request on screen", what);
    return;
  }
  assert.fail('accepted: ' + what);
};
const withChallenge = async (job, bytes) => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bytes));
  job.challenge = b64u.enc(d);
  return job;
};
(async () => {
  // A job of a kind this page does not know is never shown as an apply or
  // under any other kind's name, and cannot be approved here. (A recipe was
  // such a kind until the page learned it; `page_shows_and_signs_a_recipe`
  // covers it now.)
  assert.equal(jobLabels('trust').band, 'TRUST NEW CODE');
  assert.equal(jobLabels('apply').band, 'APPLY');
  for (const kind of ['future', undefined, '', 'constructor', '__proto__']) assert.equal(jobLabels(kind), null, String(kind));
  assert.ok(!/apply/i.test(UNKNOWN_KIND));
  const at = id => document.getElementById(id);
  const futureJob = {id: 3, kind: 'future', project: 'some-name', nonce: 'n', reason: 'r', match_code: 'M', expires: 0,
    scope: {kind: 'future', project: 'some-name', recipe: 'some-name', definition: 'd'.repeat(64), args: 'a'.repeat(64), tree: null, runner_nonce: 'e'.repeat(64)},
    display: {recipe: {description: 'x', args: [], secrets: []}}};
  showJob(futureJob);
  assert.equal(at('jobband').textContent, 'UNKNOWN REQUEST');
  assert.equal(at('jobband').className, 'band unknown');
  assert.equal(at('jobheading').textContent, 'A request of kind future');
  assert.equal(at('jobapprove').textContent, 'Cannot approve here');
  for (const id of ['jobband', 'jobheading', 'jobapprove']) assert.ok(!/apply|run/i.test(at(id).textContent), id);
  // Once the hold is over, decline works and approve stays off.
  releasedGen = renderGen; releaseJobButtons();
  assert.equal(at('jobdecline').disabled, false);
  assert.equal(at('jobapprove').disabled, true);
  await refused({...futureJob, challenge: 'AAAA'}, 'a job of an unknown kind');
  // A known kind is as it was.
  showJob({id: 4, kind: 'apply', project: 'p', nonce: 'n', reason: 'r', match_code: 'M', expires: 0, scope: {kind: 'apply', project: 'p'}, display: {}});
  assert.equal(at('jobband').textContent, 'APPLY');
  assert.equal(at('jobheading').textContent, 'Apply to p');
  assert.equal(at('jobapprove').textContent, 'Apply');
  releasedGen = renderGen; releaseJobButtons();
  assert.equal(at('jobapprove').disabled, false);
  showJob(null);

  let applyIndex = 0;
  for (const v of V.vectors) {
    const bytes = {trust: trustBytes, apply: applyBytes, recipe: recipeBytes}[v.kind](v.scope, v.nonce);
    assert.equal(bytes, v.bytes_to_sign, v.name);
    assert.equal(await sha(bytes), v.challenge_sha256_hex, v.name);
    if (v.kind === 'apply') {
      const text = Object.values(V.address_texts)[applyIndex++];
      assert.equal(addressText(text.split('\n').slice(0, -1)), text, v.name);
      assert.equal(await sha(text), v.scope.addresses, v.name);
      const lines = parseAddressText(text);
      const c = countActions(lines);
      assert.deepEqual(c, v.scope.counts, v.name);
      assert.equal(c.delete + c.replace > 0, v.scope.destructive, v.name);
    }
  }
  // The second trust text, from the app's own vectors: built and accepted.
  assert.ok(V2.vectors.length >= 3);
  for (const v of V2.vectors) {
    const bytes = trustBytes(v.scope, v.nonce);
    assert.equal(bytes, v.bytes_to_sign, v.name);
    assert.equal(await sha(bytes), v.challenge_sha256_hex, v.name);
    const scope = {kind: 'trust', ...v.scope};
    assert.equal(scopeWellFormed(scope), true, v.name);
    assert.equal(scopeWellFormed({...scope, runner_nonce: 'e'.repeat(63)}), false, v.name);
    assert.equal(scopeWellFormed({...scope, runner_nonce: 'e'.repeat(56) + '\nnonce=x'}), false, v.name);
  }
  assert.equal(parseAddressText('create a\nbogus b\n'), null);
  assert.equal(parseAddressText('create a\nupdate x'), null);
  assert.equal(parseAddressText('create a\u2028update x\n'), null);
  assert.equal(parseAddressText('create \n'), null);
  assert.deepEqual(parseAddressText(''), []);

  const base = '{"a":1,"b":"x","c":[1]}';
  const next = '{"b":"y","c":[1],"d":null}';
  const delta = variableDiff(base, next);
  assert.deepEqual(delta.added.map(x => x.key), ['d']);
  assert.deepEqual(delta.removed.map(x => x.key), ['a']);
  assert.deepEqual(delta.changed.map(x => x.key), ['b']);
  assert.equal(delta.changed[0].old, '"x"');
  assert.equal(delta.changed[0].new, '"y"');
  assert.throws(() => variableDiff(null, '[1]'));

  const text = 'delete aws_instance.old\nreplace aws_db.main\ncreate aws_eip.web\n';
  const scope = {
    project: 'p', revision: 'a'.repeat(64), schema: 'b'.repeat(64),
    manifest: await sha(next), baseline_manifest: await sha(base),
    baseline_status: 'uncertain', plan: 'c'.repeat(64), destructive: true,
    counts: {create: 1, update: 0, replace: 1, delete: 1}, addresses: await sha(text),
  };
  const mkApply = async () => {
    const j = {id: 7, kind: 'apply', project: 'p', nonce: 'n1', reason: 'r', match_code: 'M', expires: 0, scope: {kind: 'apply', ...scope},
      display: {manifest: next, baseline_manifest: base, address_text: text}};
    return withChallenge(j, applyBytes(j.scope, j.nonce));
  };
  const ok = await mkApply();
  assert.ok(await verifyJob(ok));
  let j = await mkApply(); j.display.manifest = '{"b":"z"}'; await refused(j, 'manifest');
  j = await mkApply(); j.display.baseline_manifest = '{}'; await refused(j, 'baseline');
  j = await mkApply(); j.display.baseline_manifest = null; await refused(j, 'baseline dropped');
  j = await mkApply(); j.display.address_text = 'create x\n'; await refused(j, 'addresses');
  j = await mkApply(); delete j.display.address_text; await refused(j, 'no address text');
  j = await mkApply(); delete j.display.manifest; await refused(j, 'no manifest');
  j = await mkApply(); j.scope.counts = {...j.scope.counts, delete: 0, update: 1};
  j = await withChallenge(j, applyBytes(j.scope, j.nonce)); await refused(j, 'counts');
  j = await mkApply(); j.scope.destructive = false;
  j = await withChallenge(j, applyBytes(j.scope, j.nonce)); await refused(j, 'destructive');
  j = await mkApply(); j.nonce = 'n2'; await refused(j, 'nonce');
  j = await mkApply(); j.challenge = 'AAAA'; await refused(j, 'challenge');

  const bidi = String.fromCharCode(0x202e), c1 = String.fromCharCode(0x85);
  assert.equal(parseAddressText('create a' + bidi + 'b\n'), null);
  assert.equal(parseAddressText('create a' + c1 + 'b\n'), null);
  assert.equal(visible('a' + bidi + 'b' + c1 + String.fromCharCode(0x2028)), 'a\\u202eb\\u0085\\u2028');
  assert.equal(visibleDiff('x\ny'), 'x\ny');
  assert.equal(visible('x\ny'), 'x\\u000ay');

  const big = variableDiff('{"a":9007199254740992}', '{"a":9007199254740993}');
  assert.deepEqual(big.changed, [{key: 'a', old: '9007199254740992', new: '9007199254740993'}], 'integers a double cannot tell apart');
  assert.equal(variableDiff(null, '{"a":[1.2345678901234567890]}').added[0].new, '[1.2345678901234567890]');
  const tenth = variableDiff(null, '{"a":0.30000000000000004}');
  assert.equal(tenth.added[0].new, '0.30000000000000004');
  assert.equal(variableRows(tenth)[0], '+ a = 0.30000000000000004');
  assert.equal(variableDiff('{"a":1.5,"s":"9007199254740993"}', '{"a":2.5,"s":"9007199254740993"}').changed.length, 1);

  j = await mkApply(); j.kind = 'trust'; await refused(j, 'kind differs from scope');
  j = await mkApply(); j.project = 'other'; await refused(j, 'project differs from scope');
  j = await mkApply(); j.scope.project = 'bad project'; j = await withChallenge(j, applyBytes(j.scope, j.nonce)); j.project = 'bad project'; await refused(j, 'project not a slug');
  j = await mkApply(); j.scope.plan = 'A'.repeat(64); j = await withChallenge(j, applyBytes(j.scope, j.nonce)); await refused(j, 'digest not lowercase hex');
  j = await mkApply(); j.scope.baseline_status = 'bogus'; j = await withChallenge(j, applyBytes(j.scope, j.nonce)); await refused(j, 'baseline status');

  const emptyScope = {...scope, destructive: false, counts: {create: 0, update: 0, replace: 0, delete: 0}, addresses: await sha('')};
  j = {id: 9, kind: 'apply', project: 'p', nonce: 'n4', scope: {kind: 'apply', ...emptyScope}, display: {manifest: next, baseline_manifest: base, address_text: ''}};
  assert.ok(await verifyJob(await withChallenge(j, applyBytes(j.scope, j.nonce))), 'empty change list is consistent');

  assert.deepEqual(variableDiff('{"a":0}', '{"a":1e-400}').changed, [{key: 'a', old: '0', new: '1e-400'}], 'underflow is still a change');
  assert.throws(() => variableDiff(null, '{"a":1e400}'));
  assert.throws(() => variableDiff(null, '{"a":[-1e400]}'));
  assert.throws(() => variableDiff('{"a":{"b":1e999}}', '{"a":1}'));
  assert.equal(variableDiff(null, '{"a":1e-310}').added.length, 1);
  assert.equal(variableDiff('{"a":0}', '{"a":-1e-400}').changed.length, 1);
  assert.equal(variableDiff('{"a":0.0}', '{"a":1.5e3}').changed.length, 1);
  assert.equal(variableDiff('{"a":0}', '{"a":0.0e5}').changed.length, 1, 'compared as written');
  assert.equal(variableDiff('{"a":{"x":[1,true]},"b":null}', '{"a":{"x":[1,true]},"b":null}').changed.length, 0);
  assert.deepEqual(variableDiff(null, '{"__proto__":1,"constructor":2}').added.map(x => x.key), ['__proto__', 'constructor']);
  j = await mkApply(); j.display.manifest = '{"b":1e400}'; j.scope.manifest = await sha(j.display.manifest);
  await refused(await withChallenge(j, applyBytes(j.scope, j.nonce)), 'infinite number in manifest');

  const bs = String.fromCharCode(92);
  assert.equal(visible(bs + 'u202e'), bs + bs + 'u202e', 'a literal backslash is escaped');
  assert.equal(ascii(bs + 'u202e', true), bs + 'u202e');
  const hidden = [0x61c, 0x200b, 0x2060, 0xfeff, 0xad].map(c => String.fromCharCode(c)).join('') + String.fromCodePoint(0xe0001, 0xe007f);
  assert.equal(visible(hidden), bs + 'u061c' + bs + 'u200b' + bs + 'u2060' + bs + 'ufeff' + bs + 'u00ad' + bs + 'u{e0001}' + bs + 'u{e007f}');
  const rows = variableRows(variableDiff('{"k":"a' + bs + bs + 'b"}', '{"k' + bs + 'u202e":"v' + bs + '"q"}'.replace(bs + '"', bs + '"')));
  assert.deepEqual(rows[0], '+ k' + bs + 'u202e = "v' + bs + '"q"', 'a real U+202E key shows as one escape');
  const lit = variableRows(variableDiff(null, '{"k' + bs + bs + 'u202e":1}'));
  assert.equal(lit[0], '+ k' + bs + bs + 'u202e = 1', 'typed backslash-u text is told apart from the real character');
  const one = variableRows(variableDiff('{"k":"x"}', '{"k":"a' + bs + bs + 'b"}'));
  assert.equal(one[0], '~ k: "x" -> "a' + bs + bs + 'b"', 'JSON values are not escaped twice');

  assert.throws(() => variableDiff(null, '{"a":1,"a":2}'));
  assert.throws(() => variableDiff(null, '{"a":{"b":1,"c":[{"d":1,"d":2}]}}'));
  assert.throws(() => variableDiff('{"a":1,"a":1}', '{"a":1}'));
  assert.equal(variableDiff(null, '{"a":{"b":1},"c":{"b":2},"s":"{\\"x\\":1,\\"x\\":2}"}').added.length, 3);
  j = {id: 10, kind: 'apply', project: 'p', nonce: 'n5', scope: {kind: 'apply', ...scope}, display: {manifest: '{"b":1,"b":1}', baseline_manifest: base, address_text: text}};
  j.scope.manifest = await sha('{"b":1,"b":1}');
  await refused(await withChallenge(j, applyBytes(j.scope, j.nonce)), 'duplicate key in manifest');

  const timers = [];
  globalThis.setTimeout = fn => { timers.push(fn); return 0; };
  showJob(null);
  const first = await mkApply();
  showJob(first);
  assert.equal(els.jobapprove.disabled, true, 'buttons are held right after a render');
  assert.equal(els.jobdecline.disabled, true);
  timers.shift()();
  assert.equal(els.jobapprove.disabled, false, 'and released after the hold');
  const changed = await mkApply();
  changed.display.address_text = 'create z\n';
  showJob(changed);
  assert.equal(els.jobapprove.disabled, true, 'a content change holds them again');
  timers.shift()();
  assert.equal(els.jobapprove.disabled, false);
  timers.length = 0;
  showJob(first);
  showJob(changed);
  showJob(first);
  assert.equal(timers.length, 3);
  timers.shift()();
  assert.equal(els.jobapprove.disabled, true, 'an older render does not release the hold, even for the same content');
  timers.shift()();
  assert.equal(els.jobapprove.disabled, true);
  timers.shift()();
  assert.equal(els.jobapprove.disabled, false, 'the current render releases it');
  showJob(changed);
  busy = true;
  timers.shift()();
  assert.equal(els.jobapprove.disabled, true, 'not released while an approval is in progress');
  busy = false;
  timers.length = 0;

  const realFetch = globalThis.fetch;
  let fail;
  globalThis.fetch = () => new Promise((_, rej) => { fail = () => rej(new Error('offline')); });
  const settle = async p => { await new Promise(r => setImmediate(r)); fail(); await p; };
  showJob(first);
  timers.shift()();
  assert.equal(els.jobapprove.disabled, false);
  let flight = els.jobdecline.onclick();
  assert.equal(els.jobapprove.disabled, true, 'decline holds both buttons while its request is in flight');
  assert.equal(els.jobdecline.disabled, true);
  await settle(flight);
  assert.equal(els.jobapprove.disabled, false, 'and releases them after, when the hold has run out');
  timers.length = 0;
  flight = els.jobapprove.onclick();
  assert.equal(els.jobapprove.disabled, true);
  showJob(changed);
  await settle(flight);
  assert.equal(els.jobapprove.disabled, true, 'approve does not release a new render still on hold');
  assert.equal(els.jobdecline.disabled, true);
  timers.shift()();
  assert.equal(els.jobapprove.disabled, false, 'the new render releases them after its hold');
  showJob(first);
  timers.length = 0;
  flight = els.jobdecline.onclick();
  await settle(flight);
  assert.equal(els.jobdecline.disabled, true, 'decline does not release a render still on hold');
  timers.length = 0;
  globalThis.fetch = realFetch;
  showJob(null);

  const line = 'x = "a' + bs + 'nb" y = ' + bs + '"q' + bs + '" ' + bs + 'u202e ' + bs + 'U{1} p' + bs + bs + 'u';
  assert.equal(visibleDiff(line), 'x = "a' + bs + 'nb" y = ' + bs + '"q' + bs + '" ' + bs + bs + 'u202e ' + bs + bs + 'U{1} p' + bs + bs + bs + bs + 'u');
  assert.equal(visibleDiff('a' + bs + 'nb' + bidi), 'a' + bs + 'nb' + bs + 'u202e');
  assert.equal(visibleDiff('c:' + bs + 'temp' + bs + 'new'), 'c:' + bs + 'temp' + bs + 'new');
  const typedBidi = bs + 'u202e', typedTag = bs + 'u{e0001}', tag = String.fromCodePoint(0xe0001);
  assert.notEqual(visibleDiff(bs + bidi), visibleDiff(typedBidi), 'backslash before a real U+202E differs from typed text');
  assert.notEqual(visibleDiff(bs + tag), visibleDiff(typedTag), 'backslash before a real tag differs from typed text');
  assert.notEqual(visibleDiff(bs + bidi), visibleDiff(bs + typedBidi), 'and from a typed backslash before typed text');
  assert.notEqual(visibleDiff(bs + tag), visibleDiff(bs + typedTag));
  assert.equal(visibleDiff(bs + bidi), bs + bs + bs + 'u202e');
  assert.equal(visibleDiff(bs + bs + bidi), bs.repeat(5) + 'u202e');
  assert.equal(visibleDiff(bs + bs + 'u202e'), bs.repeat(4) + 'u202e');
  assert.equal(visibleDiff(bs + tag), bs + bs + bs + 'u{e0001}');
  assert.equal(visibleDiff(bs + String.fromCharCode(1)), bs + bs + bs + 'u0001');
  assert.equal(visibleDiff(bs + '\n' + bs + '\t'), bs + '\n' + bs + '\t', 'newline and tab are not escaped, so their backslash stays');

  const shown = await mkApply();
  const later = await mkApply();
  later.display.manifest = '{"b":"z"}';
  showJob(shown);
  assert.equal(jobToSign(), shown);
  showJob(later);
  assert.equal(jobToSign(), later, 'a changed display re-renders and is what gets verified');
  showJob(null);
  assert.equal(jobToSign(), null);
  const hostile = await mkApply();
  hostile.reason = 'a' + bidi + 'b';
  hostile.scope.project = 'real';
  showJob(hostile);
  assert.equal(els.jobreason.textContent, 'a\\u202eb');
  assert.equal(els.jobheading.textContent, 'Apply to real');
  assert.equal(els.jobapprove.textContent, 'Apply');

  const diff = '+++ b/main.tf\n+resource "x" "y" {}\n';
  const tscope = {
    project: 'p', baseline: null, candidate: 'a'.repeat(64), diff: await sha(diff),
    schema: 'b'.repeat(64), policy_version: 1, files_changed: 1, lines_added: 1,
    lines_removed: 0, schema_changed: false,
  };
  const mkTrust = async display => {
    const j = {id: 8, kind: 'trust', project: 'p', nonce: 'n3', reason: 'r', match_code: 'M', expires: 0, scope: {kind: 'trust', ...tscope}, display};
    return withChallenge(j, trustBytes(j.scope, j.nonce));
  };
  assert.ok(await verifyJob(await mkTrust({diff})));
  await refused(await mkTrust({diff: diff + 'x'}), 'trust diff');
  await refused(await mkTrust({}), 'trust with no diff');
  await refused(await mkTrust({external: false}), 'trust with no diff, not external');
  assert.ok(await verifyJob(await mkTrust({external: true})));
  assert.equal(verifyCommand({baseline: null}), 'shoephone-runner diff-digest none - <candidate-checkout> <project-path>');
  assert.equal(verifyCommand({baseline: 'a'.repeat(64)}), 'shoephone-runner diff-digest ' + 'a'.repeat(64) + ' <baseline-checkout> <candidate-checkout> <project-path>');
  // Runner warnings: shown through textContent and visible(), never signed.
  const realCreate = document.createElement;
  const rec = () => ({className: '', textContent: '', children: [], append(...c) { this.children.push(...c); }});
  const texts = n => [n.textContent, ...n.children.map(texts)].filter(t => t !== '').join('|');
  const rendered = async display => {
    document.createElement = rec;
    try { return renderTrust(await mkTrust(display)).map(texts); } finally { document.createElement = realCreate; }
  };
  const w = (kind, extra) => ({kind, file: 'infra/main.tf', line: 7, ...extra});
  const expectLines = [
    [w('provisioner'), 'provisioner block infra/main.tf:7'],
    [w('external_data'), 'external data source infra/main.tf:7'],
    [w('http_data'), 'HTTP data source infra/main.tf:7'],
    [w('import'), 'import block infra/main.tf:7'],
    [w('nonsensitive'), 'nonsensitive() call infra/main.tf:7'],
    [w('provider_function'), 'provider-defined function infra/main.tf:7'],
    [w('local_file_read'), 'local file read infra/main.tf:7'],
    [w('schema_variable_steers', {variable: 'region', into: 'count'}), 'agent-settable variable region reaches count infra/main.tf:7'],
  ];
  for (const [warning, line] of expectLines) assert.equal(warningLine(warning), line);
  const header = 'Runner warnings (not covered by your signature)';
  const withDiff = await rendered({diff, warnings: expectLines.map(x => x[0])});
  const wi = withDiff.findIndex(t => t.startsWith(header));
  assert.ok(wi > 0 && withDiff[0].length > 0, 'warnings follow the obligation statement');
  assert.ok(withDiff[wi].includes('provisioner block infra/main.tf:7'));
  assert.ok(withDiff[wi].includes('agent-settable variable region reaches count infra/main.tf:7'));
  assert.ok(!withDiff[wi].includes('No warnings'));
  assert.ok(withDiff.findIndex(t => t.startsWith('diff')) > wi, 'warnings come before the diff');
  for (const display of [{diff}, {diff, warnings: []}, {external: true}]) {
    const out = await rendered(display);
    const i = out.findIndex(t => t.startsWith(header));
    assert.ok(i > 0 && out[i].endsWith('No warnings'), JSON.stringify(display));
  }
  const more = await rendered({diff, warnings: [w('import')], warnings_omitted: 50});
  assert.ok(more.find(t => t.startsWith(header)).endsWith('50 more warnings not shown'));
  assert.ok(!withDiff[wi].includes('more warnings'));
  const hostileOut = await rendered({diff, warnings: [w('provisioner', {file: 'a' + bidi + 'b.tf'}), w('bogus<b>')]});
  const hi = hostileOut.find(t => t.startsWith(header));
  assert.ok(hi.includes('a\\u202eb.tf') && !hi.includes(bidi), 'hidden characters are escaped');
  assert.ok(hi.includes('unknown warning bogus<b>'), 'an unknown kind is shown, not dropped');
  // Warnings change nothing about verification.
  assert.ok(await verifyJob(await mkTrust({diff, warnings: [w('provisioner')]})));
  assert.ok(await verifyJob(await mkTrust({external: true, warnings: [w('import')]})));
  await refused(await mkTrust({diff: diff + 'x', warnings: [w('provisioner')]}), 'warnings do not rescue a bad diff');
  // The apply details name the signed revision and schema, shortened.
  document.createElement = rec;
  let applyOut;
  try { applyOut = renderApply(await mkApply()).map(texts); } finally { document.createElement = realCreate; }
  assert.equal(applyOut.find(t => t.startsWith('baseline')), 'baseline|uncertain|revision|' + 'a'.repeat(12) + '|schema|' + 'b'.repeat(12));
  console.log('harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

#[test]
fn page_rebuilds_trust_and_apply_bytes() {
    let script = inline_script(PAGE);
    let vectors = include_str!("fixtures/job-scope-vectors.json");
    let v2 = include_str!("fixtures/trust-v2-vectors.json");
    let program = format!(
        "{NODE_PRELUDE}\n{script}\nconst V = {vectors};\nconst V2 = {v2};\n{NODE_HARNESS}\n"
    );
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "skipping: node is not runnable ({e}); the page's byte formats were not checked"
            );
            return;
        }
    };
    child
        .stdin
        .take()
        .unwrap()
        .write_all(program.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "the page's job verification failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The page's recipe view: it rebuilds a recipe scope's bytes as the vectors
/// have them, recomputes the arguments digest as the runner does, applies the
/// daemon's display rules before it shows or signs, and signs only what it
/// showed.
const RECIPE_HARNESS: &str = r#"
const assert = require('node:assert/strict');
const sha = async s => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), b => b.toString(16).padStart(2, '0')).join('');
};
const refused = async (job, what) => {
  try { await verifyJob(job); } catch (e) {
    assert.equal(e.message, "the daemon's challenge does not match the request on screen", what);
    return;
  }
  assert.fail('accepted: ' + what);
};
const withChallenge = async (job, bytes) => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bytes));
  job.challenge = b64u.enc(d);
  return job;
};
(async () => {
  // Every recipe vector: the bytes, and the challenge in both spellings.
  const recipeVectors = V.vectors.filter(v => v.kind === 'recipe');
  assert.equal(recipeVectors.length, 2);
  for (const v of recipeVectors) {
    const bytes = recipeBytes(v.scope, v.nonce);
    assert.equal(bytes, v.bytes_to_sign, v.name);
    assert.equal(await sha(bytes), v.challenge_sha256_hex, v.name);
    const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bytes));
    assert.equal(b64u.enc(d), v.challenge_base64url, v.name);
    assert.ok(scopeWellFormed({kind: 'recipe', ...v.scope}), v.name);
  }

  // The arguments digest is the runner's, for every list the Rust side
  // computed, including an empty list, an empty argument and bytes that are
  // not ASCII (lengths are in bytes).
  assert.ok(R.args.length >= 6);
  for (const {list, digest} of R.args) assert.equal(await argsDigest(list), digest, JSON.stringify(list));

  // The two character rules are the daemon's, code point by code point.
  let ri = 0;
  const unseenByRust = cp => {
    while (ri < R.unseen.length && R.unseen[ri][1] < cp) ri += 1;
    return ri < R.unseen.length && R.unseen[ri][0] <= cp;
  };
  let checked = 0;
  for (let cp = 0; cp <= 0x10ffff; cp += 1) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const ch = String.fromCodePoint(cp);
    if (UNSEEN.test(ch) !== unseenByRust(cp)) assert.fail('unseen differs at U+' + cp.toString(16));
    if (PLAIN_ASCII.test(ch) !== R.plain.includes(cp)) assert.fail('plain ASCII differs at U+' + cp.toString(16));
    checked += 1;
  }
  assert.equal(checked, 0x110000 - 0x800);
  assert.equal(R.plain.length, 95);

  // A recipe job as the daemon's pending view carries it.
  const v0 = recipeVectors.find(v => v.scope.tree === null);
  const args = ['--name', 'stale-host', '--type', 'A'];
  const mk = async (change) => {
    const j = {id: 11, kind: 'recipe', project: v0.scope.recipe, nonce: v0.nonce, reason: 'r', match_code: 'M', expires: 0,
      scope: {kind: 'recipe', ...v0.scope, args: await argsDigest(args)},
      display: {recipe: {description: 'Rotate the example logs', args: [...args], secrets: ['dns-zone-token']}}};
    if (change) await change(j);
    return j;
  };
  const signed = async (change) => { const j = await mk(change); return withChallenge(j, recipeBytes(j.scope, j.nonce)); };

  // It signs exactly the vector's bytes, with the arguments digest it
  // computed itself from what is on screen.
  const ok = await signed();
  const bytes = await verifyJob(ok);
  assert.equal(bytes, v0.bytes_to_sign.replace('args=' + v0.scope.args, 'args=' + await argsDigest(args)));
  assert.ok(bytes.startsWith('shoephone-recipe-v1\nrecipe=rotate-logs\n'));
  assert.ok(bytes.endsWith('\nnonce=' + v0.nonce + '\n'));
  // No arguments and no secrets is a recipe too.
  assert.ok(await verifyJob(await signed(async j => { j.display.recipe.args = []; j.display.recipe.secrets = []; j.scope.args = await argsDigest([]); })));
  assert.ok(await verifyJob(await signed(j => { delete j.display.recipe.secrets; })));

  // What is on screen must be what was signed.
  await refused(await signed(j => { j.display.recipe.args[1] = 'other-host'; }), 'an argument changed');
  await refused(await signed(j => { j.display.recipe.args.push('--force'); }), 'an argument added');
  await refused(await signed(j => { j.display.recipe.args = ['--name stale-host', '--type', 'A']; }), 'two arguments joined');
  await refused(await signed(j => { j.display.recipe.args.pop(); }), 'an argument dropped');
  await refused(await signed(j => { delete j.display.recipe; }), 'no recipe display');
  await refused(await signed(j => { j.display.recipe.args = 'x'; }), 'arguments not a list');
  await refused(await signed(j => { j.display.recipe.args = [1, 2]; }), 'arguments not text');
  await refused(await signed(j => { delete j.display.recipe.description; }), 'no description');
  let j = await signed(); j.nonce = 'other'; await refused(j, 'nonce');
  j = await signed(); j.challenge = 'AAAA'; await refused(j, 'challenge');
  j = await signed(); j.kind = 'apply'; await refused(j, 'kind differs from scope');
  j = await signed(); j.project = 'other-recipe'; await refused(j, 'name differs from scope');
  await refused(await signed(j => { j.scope.recipe = 'bad name'; j.project = 'bad name'; }), 'name not a slug');
  await refused(await signed(j => { j.scope.definition = 'D'.repeat(64); }), 'digest not lowercase hex');
  await refused(await signed(j => { j.scope.runner_nonce = 'abc'; }), 'runner nonce not a digest');
  // A scope that pins a source tree is signed only with a commit to show
  // for it (B10). Without one there is nothing to show, so nothing is signed.
  await refused(await signed(j => { j.scope.tree = 'c'.repeat(64); }), 'a pinned source tree and no commit');
  // The vector that pins a tree: the page signs exactly its bytes, with the
  // tree digest in them, when the display names a commit.
  const v1 = recipeVectors.find(v => v.scope.tree !== null);
  const commit = 'a1b2c3d4'.repeat(5), subjectLine = 'Publish the December page';
  const pin = j => { j.scope.tree = v1.scope.tree; j.display.recipe.source = {commit, subject: subjectLine}; };
  const pinnedOk = await signed(pin);
  const pinnedBytes = await verifyJob(pinnedOk);
  assert.ok(pinnedBytes.includes('\ntree=' + v1.scope.tree + '\n'), pinnedBytes);
  assert.ok(await verifyJob(await signed(j => { pin(j); j.display.recipe.source.commit = 'f0'.repeat(32); })), 'a 64-character commit id');
  assert.ok(await verifyJob(await signed(j => { pin(j); j.display.recipe.source.subject = ''; })), 'a commit with no message');
  assert.ok(await verifyJob(await signed(j => { pin(j); delete j.display.recipe.source.subject; })), 'no subject sent');
  assert.ok(await verifyJob(await signed(j => { pin(j); j.display.recipe.source.subject = 'x'.repeat(200); })));
  // The tree in the signed bytes is the scope's: another digest is another
  // challenge, so a tree swapped under the same display is not signed.
  { const j = await signed(pin); j.scope.tree = 'd'.repeat(64); await refused(j, 'the tree digest changed after the challenge'); }
  { const j = await signed(pin); j.scope.tree = null; delete j.display.recipe.source; await refused(j, 'the tree dropped after the challenge'); }
  // The commit id is hex of a fixed length, and the subject one readable
  // line: the rules of crates/approver/src/text.rs.
  for (const bad of ['', 'a1b2c3d4'.repeat(5).toUpperCase(), 'a'.repeat(39), 'a'.repeat(41), 'a'.repeat(63), 'g'.repeat(40), 'a'.repeat(39) + ' ', 'a'.repeat(39) + '\n', String.fromCharCode(0x430).repeat(40), 7]) {
    await refused(await signed(j => { pin(j); j.display.recipe.source.commit = bad; }), 'commit ' + JSON.stringify(bad));
  }
  await refused(await signed(j => { pin(j); j.display.recipe.source = 'a1b2c3d4'.repeat(5); }), 'a source that is not an object');
  await refused(await signed(j => { pin(j); delete j.display.recipe.source.commit; }), 'no commit id');
  await refused(await signed(j => { pin(j); j.display.recipe.source.subject = 'x'.repeat(201); }), 'a subject too long');
  await refused(await signed(j => { pin(j); j.display.recipe.source.subject = 7; }), 'a subject that is not text');
  for (const bad of [String.fromCharCode(0xa0), String.fromCharCode(0x202e), String.fromCharCode(0x200b), '\n', '\t', String.fromCharCode(0x1b), String.fromCodePoint(0xe0001)]) {
    await refused(await signed(j => { pin(j); j.display.recipe.source.subject = 'Publish' + bad + 'page'; }), 'subject ' + JSON.stringify(bad));
  }
  // The page's copy of the two rules agrees with the Rust functions on
  // every case the Rust side sent, each tried through verifyJob itself.
  assert.ok(R.commits.length >= 14 && R.subjects.length >= 10);
  for (const c of R.commits) {
    assert.equal(COMMIT_ID.test(c.text), c.ok, 'commit id rule differs for ' + JSON.stringify(c.text));
    const j = await signed(j => { pin(j); j.display.recipe.source.commit = c.text; });
    if (c.ok) assert.ok(await verifyJob(j)); else await refused(j, 'commit ' + JSON.stringify(c.text));
  }
  for (const c of R.subjects) {
    const j = await signed(j => { pin(j); j.display.recipe.source.subject = c.text; });
    if (c.ok) assert.ok(await verifyJob(j), JSON.stringify(c.text)); else await refused(j, 'subject ' + JSON.stringify(c.text));
  }
  // A commit named for a scope that pins no tree is refused too: the
  // display must not suggest a source the signed bytes do not have.
  await refused(await signed(j => { j.display.recipe.source = {commit, subject: subjectLine}; }), 'a commit and no pinned tree');
  // A recipe scope under another kind's name is not a recipe.
  await refused(await signed(j => { j.scope.kind = 'future'; j.kind = 'future'; }), 'unknown kind');

  // The display rules, applied here even though the bytes and the digest
  // are consistent: the daemon letting such text through must not be enough.
  const nbsp = String.fromCharCode(0xa0), bidi = String.fromCharCode(0x202e), vs = String.fromCharCode(0xfe0f);
  const zwsp = String.fromCharCode(0x200b), e = String.fromCharCode(0xe9), cyr = String.fromCharCode(0x430);
  for (const bad of ['stale' + nbsp + 'host', 'caf' + e, 'st' + cyr + 'le', 'a' + zwsp + 'b', 'a\tb', 'a\nb', bidi + 'tsoh', String.fromCharCode(0x7f)]) {
    await refused(await signed(async j => { j.display.recipe.args[1] = bad; j.scope.args = await argsDigest(j.display.recipe.args); }), 'argument ' + JSON.stringify(bad));
    await refused(await signed(j => { j.display.recipe.secrets = [bad]; }), 'secret name ' + JSON.stringify(bad));
  }
  await refused(await signed(j => { j.display.recipe.secrets = ['']; }), 'an empty secret name');
  await refused(await signed(j => { j.display.recipe.secrets = ['k'.repeat(257)]; }), 'a secret name too long');
  await refused(await signed(j => { j.display.recipe.secrets = Array(65).fill('k'); }), 'too many secret names');
  await refused(await signed(async j => { j.display.recipe.args = Array(65).fill('a'); j.scope.args = await argsDigest(j.display.recipe.args); }), 'too many arguments');
  await refused(await signed(async j => { j.display.recipe.args = ['a'.repeat(4097)]; j.scope.args = await argsDigest(j.display.recipe.args); }), 'an argument too long');
  assert.ok(await verifyJob(await signed(async j => { j.display.recipe.args = ['a'.repeat(4096), '', ' lead', '~!@ {}']; j.scope.args = await argsDigest(j.display.recipe.args); })), 'every printable ASCII argument is allowed');
  for (const bad of [nbsp, bidi, vs, zwsp, '\n', String.fromCharCode(0x3000), String.fromCharCode(0x2800), String.fromCodePoint(0xe0001)]) {
    await refused(await signed(j => { j.display.recipe.description = 'Rotate' + bad + 'logs'; }), 'description ' + JSON.stringify(bad));
  }
  await refused(await signed(j => { j.display.recipe.description = 'x'.repeat(201); }), 'a description too long');
  // Other letters are allowed in a description, as the daemon allows them.
  assert.ok(await verifyJob(await signed(j => { j.display.recipe.description = 'Supprime un enregistrement, ' + e + 't' + e; })));

  // What is shown. The band, the heading and the button say what it is.
  const at = id => document.getElementById(id);
  assert.deepEqual(jobLabels('recipe'), {band: 'RUN A COMMAND', cls: 'recipe', heading: 'Run the command ', approve: 'Run this command', button: 'ok'});
  showJob(ok);
  assert.equal(at('jobband').textContent, 'RUN A COMMAND');
  assert.equal(at('jobband').className, 'band recipe');
  assert.equal(at('jobheading').textContent, 'Run the command rotate-logs');
  assert.equal(at('jobapprove').textContent, 'Run this command');
  releasedGen = renderGen; releaseJobButtons();
  assert.equal(at('jobapprove').disabled, false, 'a recipe can be approved once the hold is over');
  assert.equal(at('jobdecline').disabled, false);
  assert.equal(jobToSign(), ok);
  showJob(null);

  const realCreate = document.createElement;
  const rec = () => ({className: '', textContent: '', children: [], append(...c) { this.children.push(...c); }});
  const texts = n => [n.textContent, ...n.children.map(texts)].filter(t => t !== '').join('|');
  const rendered = job => {
    document.createElement = rec;
    try { return renderRecipe(job).map(texts); } finally { document.createElement = realCreate; }
  };
  // Two parts, each under a heading in words. First what the page checked
  // against the signed bytes: the name and each argument on its own line, in
  // quotes, so where one ends is plain. Then, set apart, what only the
  // daemon says: the description and the secret names, labeled as not
  // covered by the signature.
  const signedHead = 'Checked against what you sign', unsignedHead = 'From the daemon, not covered by your signature';
  assert.equal(RECIPE_SIGNED, signedHead);
  assert.equal(RECIPE_UNSIGNED, unsignedHead);
  const note = 'This page cannot check the description or the secret names below against what you sign. Decide by the recipe name and the arguments above.';
  const out = rendered(await signed(async j => { j.display.recipe.args = ['--name', 'two words', '', ' lead']; j.scope.args = await argsDigest(j.display.recipe.args); }));
  assert.deepEqual(out, [
    signedHead + '|recipe|rotate-logs|arguments, one per line (4)|"--name"|"two words"|""|" lead"|definition digest|' + v0.scope.definition.slice(0, 12) + '|source tree|none',
    unsignedHead + '|' + note + '|description|Rotate the example logs|secrets the command receives (names only)|"dns-zone-token"',
  ]);
  // The label is there for every recipe job, with or without secrets, and
  // the description and secret names are never in the checked part.
  for (const change of [undefined, j => { j.display.recipe.secrets = []; }, j => { delete j.display.recipe.secrets; }]) {
    const parts = rendered(await signed(change));
    assert.equal(parts.length, 2);
    assert.ok(parts[1].startsWith(unsignedHead + '|' + note + '|description|Rotate the example logs|'), parts[1]);
    assert.ok(!parts[0].includes('Rotate the example logs') && !parts[0].includes('dns-zone-token') && !parts[0].includes('description'), parts[0]);
    assert.ok(!parts[1].includes('--name') && !parts[1].includes('stale-host'), parts[1]);
  }
  // Review finding S-F1: two arguments that differ only in how many spaces
  // they hold must not look alike. This harness has no layout engine, so it
  // cannot see what a browser draws. It checks the three things that decide
  // it: the text handed to the page differs; every argument and secret-name
  // line carries the class `argline`; and the stylesheet gives that class
  // `white-space: break-spaces` (every space kept as written) in a
  // fixed-width font.
  const liText = async list => {
    document.createElement = rec;
    try {
      const nodes = renderRecipe(await signed(async j => { j.display.recipe.args = list; j.scope.args = await argsDigest(list); }));
      const lines = [];
      const walk = n => { if (n.className === 'argline') lines.push(n.textContent); n.children.forEach(walk); };
      nodes.forEach(walk);
      return lines;
    } finally { document.createElement = realCreate; }
  };
  const one = await liText(['a b']), two = await liText(['a  b']);
  assert.deepEqual(one, ['"a b"', '"dns-zone-token"']);
  assert.deepEqual(two, ['"a  b"', '"dns-zone-token"'], 'the second space reaches the page, on an argline');
  assert.notEqual(one[0], two[0]);
  assert.deepEqual(await liText([' lead', 'trail  ']), ['" lead"', '"trail  "', '"dns-zone-token"']);
  assert.ok(/\.job li\.argline \{[^}]*white-space: break-spaces;[^}]*font-family: ui-monospace/.test(CSS_TEXT), 'spaces are kept as written, in a fixed-width font');
  // The distinction is a class with a border and the words, not a color.
  document.createElement = rec;
  let boxes;
  try { boxes = renderRecipe(ok); } finally { document.createElement = realCreate; }
  assert.deepEqual(boxes.map(n => n.className), ['signedpart', 'unsignedpart']);
  assert.ok(/\.unsignedpart \{ border: 2px dashed/.test(CSS_TEXT));
  const empty = rendered(await signed(async j => { j.display.recipe.args = []; j.display.recipe.secrets = []; j.scope.args = await argsDigest([]); }));
  assert.ok(empty[0].includes('|arguments, one per line (0)|no arguments|'), empty[0]);
  assert.ok(empty[1].endsWith('|secrets the command receives (names only)|none'), empty[1]);
  // Text that breaks a rule is shown as escapes under a warning that says
  // not to approve, never as it would have been read.
  const bs = String.fromCharCode(92);
  const hostile = rendered(await signed(j => {
    j.display.recipe.args = ['st' + cyr + 'le', 'a' + nbsp + 'b', bs + 'u0430'];
    j.display.recipe.description = 'Rotate' + nbsp + 'logs' + bidi;
    j.display.recipe.secrets = ['k' + zwsp];
  }));
  assert.ok(hostile[0].startsWith('This request cannot be approved here. Do not approve.|'), hostile[0]);
  assert.ok(hostile[0].includes('description') && hostile[0].includes('argument list') && hostile[0].includes('secret name'), hostile[0]);
  assert.ok(hostile[1].includes('|arguments, one per line (3)|"st' + bs + 'u0430le"|"a' + bs + 'u00a0b"|"' + bs + bs + 'u0430"|'), hostile[1]);
  assert.ok(hostile[2].includes('|description|Rotate' + bs + 'u00a0logs' + bs + 'u202e|'), hostile[2]);
  assert.ok(hostile[2].endsWith('|secrets the command receives (names only)|"k' + bs + 'u200b"'), hostile[2]);
  for (const line of hostile) for (const c of [cyr, nbsp, bidi, zwsp]) assert.ok(!line.includes(c), 'raw character shown: ' + JSON.stringify(line));
  // A pinned source tree. The digest is in the checked part, whole. The
  // commit and its subject are in the part labeled as not covered by the
  // signature, under a sentence that says so, and never in the checked part.
  const commitNote = 'This command runs in a copy of a source tree. You sign the digest of that tree, shown above. The commit and its subject line below are what the runner reported for it; this page cannot check them against the digest.';
  assert.equal(RECIPE_COMMIT_NOTE, commitNote);
  const treed = rendered(pinnedOk);
  assert.deepEqual(treed, [
    signedHead + '|recipe|rotate-logs|arguments, one per line (4)|"--name"|"stale-host"|"--type"|"A"|definition digest|' + v0.scope.definition.slice(0, 12) + '|source tree|' + v1.scope.tree.slice(0, 12) + '|source tree digest, whole|' + v1.scope.tree,
    unsignedHead + '|' + note + '|description|Rotate the example logs|secrets the command receives (names only)|"dns-zone-token"|' + commitNote + '|source commit|' + commit + '|subject line of that commit|' + subjectLine,
  ]);
  assert.ok(!treed[0].includes(commit) && !treed[0].includes(subjectLine), treed[0]);
  const noSubject = rendered(await signed(j => { pin(j); j.display.recipe.source.subject = ''; }));
  assert.ok(noSubject[1].endsWith('|subject line of that commit|none'), noSubject[1]);
  // A pinned tree with no commit, and a hostile commit or subject, are shown
  // under the warning, escaped, and are not signed.
  const bare = rendered(await signed(j => { j.scope.tree = 'c'.repeat(64); }));
  assert.ok(bare[0].startsWith('This request cannot be approved here. Do not approve.|') && bare[0].includes('pins a source tree'), bare[0]);
  assert.ok(bare[2].endsWith('|source commit|none|subject line of that commit|none'), bare[2]);
  const hostileCommit = rendered(await signed(j => { pin(j); j.display.recipe.source = {commit: 'a'.repeat(39) + bidi, subject: 'Publish' + nbsp + 'page' + zwsp}; }));
  assert.ok(hostileCommit[0].startsWith('This request cannot be approved here. Do not approve.|') && hostileCommit[0].includes('not a commit id'), hostileCommit[0]);
  assert.ok(hostileCommit[2].endsWith('|source commit|' + 'a'.repeat(39) + bs + 'u202e|subject line of that commit|Publish' + bs + 'u00a0page' + bs + 'u200b'), hostileCommit[2]);
  for (const line of hostileCommit) for (const c of [nbsp, bidi, zwsp]) assert.ok(!line.includes(c), 'raw character shown: ' + JSON.stringify(line));
  const stray = rendered(await signed(j => { j.display.recipe.source = {commit, subject: subjectLine}; }));
  assert.ok(stray[0].includes('pins no source tree'), stray[0]);
  assert.deepEqual(rendered(await signed(j => { delete j.display.recipe; })), ['This request cannot be approved here. Do not approve.|The daemon sent nothing to show for this command.']);
  // A header that disagrees with the scope is called out, as for the others.
  const body = [];
  at('jobbody').replaceChildren = (...nodes) => { body.length = 0; body.push(...nodes); };
  document.createElement = rec;
  try { showJob(await signed(j => { j.project = 'other-recipe'; })); } finally { document.createElement = realCreate; }
  assert.equal(body[0].textContent, 'The request header disagrees with the signed scope. Do not approve.');
  console.log('recipe harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

/// What the page's rules are compared with: the runner's arguments digest
/// for a handful of lists, and every code point the daemon's two character
/// rules name.
fn rust_side() -> String {
    use shoephone::runner::recipe::args_digest;
    use shoephone::text::{plain_ascii, readable, unseen};
    let lists: Vec<Vec<&str>> = vec![
        vec![],
        vec![""],
        vec!["", ""],
        vec!["--name", "old-host", "--type", "TXT"],
        vec!["two words", " lead", "trail "],
        vec!["a\nb", "5:abcde"],
        vec!["caf\u{e9}", "\u{4e2d}\u{6587}", "\u{1f600}"],
    ];
    let args: Vec<serde_json::Value> = lists
        .iter()
        .map(|list| {
            let owned: Vec<String> = list.iter().map(|a| a.to_string()).collect();
            serde_json::json!({ "list": owned, "digest": args_digest(&owned) })
        })
        .collect();
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut plain = Vec::new();
    let mut unclean: Vec<(u32, u32)> = Vec::new();
    for cp in 0..=0x10ffff_u32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        // `readable` is `unseen` over every character; hold the two together.
        assert_eq!(readable(&c.to_string(), 1), !unseen(c), "U+{cp:x}");
        if unseen(c) {
            match ranges.last_mut() {
                Some((_, end)) if *end + 1 == cp => *end = cp,
                _ => ranges.push((cp, cp)),
            }
        }
        if !shoephone::scope::clean(&c.to_string()) {
            match unclean.last_mut() {
                Some((_, end)) if *end + 1 == cp => *end = cp,
                _ => unclean.push((cp, cp)),
            }
        }
        if plain_ascii(&c.to_string(), 4) {
            plain.push(cp);
        }
    }
    // Commit ids and subject lines, each with what
    // `crates/approver/src/text.rs` says of it, for the page's own copy of the
    // two rules to be held to.
    let commits: Vec<serde_json::Value> = [
        "a1b2c3d4".repeat(5),
        "f0".repeat(32),
        String::new(),
        "a".repeat(39),
        "a".repeat(41),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(40),
        "g".repeat(40),
        format!("{} ", "a".repeat(39)),
        format!("{}\n", "a".repeat(39)),
        format!("{}\n", "a".repeat(40)),
        "\u{430}".repeat(40),
        "\u{ff11}".repeat(40),
    ]
    .iter()
    .map(|text| serde_json::json!({ "text": text, "ok": shoephone::text::commit_id(text) }))
    .collect();
    let subjects: Vec<serde_json::Value> = [
        String::new(),
        "Publish the December page".to_string(),
        "x".repeat(200),
        "x".repeat(201),
        "\u{e9}".repeat(200),
        "\u{1f600}".repeat(200),
        "\u{1f600}".repeat(201),
        "a\nb".to_string(),
        "a\u{a0}b".to_string(),
        "a\u{202e}b".to_string(),
    ]
    .iter()
    .map(|text| serde_json::json!({ "text": text, "ok": shoephone::text::subject(text) }))
    .collect();
    serde_json::json!({
        "args": args, "unseen": ranges, "unclean": unclean, "plain": plain, "commits": commits, "subjects": subjects
    })
    .to_string()
}

#[test]
fn page_shows_and_signs_a_recipe() {
    let script = inline_script(PAGE);
    let vectors = include_str!("fixtures/job-scope-vectors.json");
    let rust = rust_side();
    // The page's stylesheet, for the one check that the unsigned part is
    // set apart by a border and not by a color alone.
    let css = serde_json::to_string(PAGE.split("</style>").next().unwrap()).unwrap();
    let program = format!(
        "{NODE_PRELUDE}\n{script}\nconst V = {vectors};\nconst R = {rust};\nconst CSS_TEXT = {css};\n{RECIPE_HARNESS}\n"
    );
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "skipping: node is not runnable ({e}); the page's recipe view was not checked"
            );
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's recipe view failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("recipe harness ok"));
}

/// What a person reads before approving a trust or an apply (review finding
/// F1 of the final security review): nothing outside printable ASCII is shown
/// as itself, so neither an invisible character nor a look-alike letter can
/// make two different texts read the same.
const WIDE_HARNESS: &str = r#"
const assert = require('node:assert/strict');
const sha = async s => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), b => b.toString(16).padStart(2, '0')).join('');
};
(async () => {
  const bs = String.fromCharCode(92), vs = String.fromCharCode(0xfe0f), cyr = String.fromCharCode(0x430);

  // Everything the page's earlier, shorter list escaped is still unseen, here
  // and to the daemon; visible() escapes exactly that set and the backslash,
  // ascii() everything outside printable ASCII. Code point by code point.
  const EARLIER = /[\u{0}-\u{8}\u{9}\u{a}\u{b}-\u{1f}\u{7f}-\u{9f}\u{ad}\u{61c}\u{200b}\u{200e}-\u{200f}\u{2028}-\u{202e}\u{2060}\u{2066}-\u{2069}\u{feff}\u{e0000}-\u{e007f}]/u;
  let ri = 0;
  const unseenByRust = cp => {
    while (ri < R.unseen.length && R.unseen[ri][1] < cp) ri += 1;
    return ri < R.unseen.length && R.unseen[ri][0] <= cp;
  };
  let earlier = 0;
  for (let cp = 0; cp <= 0x10ffff; cp += 1) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const ch = String.fromCodePoint(cp), u = unseenByRust(cp);
    if (EARLIER.test(ch)) { earlier += 1; if (!u || !UNSEEN.test(ch)) assert.fail('no longer unseen: U+' + cp.toString(16)); }
    if ((visible(ch) !== ch) !== (u || ch === bs)) assert.fail('visible differs at U+' + cp.toString(16));
    const wide = cp < 0x20 || cp > 0x7e || ch === bs;
    if ((ascii(ch) !== ch) !== wide) assert.fail('ascii differs at U+' + cp.toString(16));
    if ((visibleDiff(ch) !== ch) !== (wide && ch !== bs && ch !== '\t' && ch !== '\n')) assert.fail('block differs at U+' + cp.toString(16));
  }
  assert.ok(earlier > 150, String(earlier));

  // The reviewer's example, through the card: the diff shows the selector.
  const diff = '+++ b/main.tf\n+  source_ranges = lookup(local.nets, "office' + vs + '", ["0.0.0.0/0"])\n+  tier = "pr' + cyr + 'd"\n';
  const scope = {project: 'p', baseline: null, candidate: 'a'.repeat(64), diff: await sha(diff),
    schema: 'b'.repeat(64), policy_version: 1, files_changed: 1, lines_added: 2, lines_removed: 0, schema_changed: false};
  const job = {id: 8, kind: 'trust', project: 'p', nonce: 'n3', reason: 'r', match_code: 'M', expires: 0,
    scope: {kind: 'trust', ...scope}, display: {diff, warnings: [{kind: 'bogus' + vs, file: 'm' + cyr + 'in.tf', line: 1},
      {kind: 'schema_variable_steers', file: 'a.tf', line: 2, variable: 'n' + vs, into: 'co' + cyr + 'nt'}]}};
  const realCreate = document.createElement;
  const rec = () => ({className: '', textContent: '', children: [], append(...c) { this.children.push(...c); }});
  const texts = n => [n.textContent, ...n.children.map(texts)].join('');
  const rendered = (render, j) => {
    document.createElement = rec;
    try { return render(j).map(texts).join('\n'); } finally { document.createElement = realCreate; }
  };
  const printableOnly = text => assert.ok(/^[\x20-\x7e\t\n]*$/.test(text), JSON.stringify(text));
  const shown = rendered(renderTrust, job);
  assert.ok(shown.includes('lookup(local.nets, "office' + bs + 'ufe0f", ["0.0.0.0/0"])'), shown);
  assert.ok(shown.includes('tier = "pr' + bs + 'u0430d"'), shown);
  assert.ok(shown.includes('m' + bs + 'u0430in.tf:1') && shown.includes('co' + bs + 'u0430nt'), shown);
  printableOnly(shown);
  // The bytes that are signed are the bytes as they came.
  const signed = trustBytes(job.scope, job.nonce);
  job.challenge = b64u.enc(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(signed)));
  assert.equal(await verifyJob(job), signed);
  // A diff that was typed to look like the escape is another text on screen.
  assert.notEqual(visibleDiff('office' + vs), visibleDiff('office' + bs + 'ufe0f'));

  // A tab is kept in a line's indentation, after the diff's marker, and
  // nowhere else: far along a line it is drawn with no width.
  const tab = String.fromCharCode(9), nine = bs + 'u0009';
  for (const kept of ['+' + tab + tab + 'x = 1', '+  ' + tab + 'x', tab + 'x', tab + tab + 'x']) {
    assert.equal(visibleDiff(kept), kept, JSON.stringify(kept));
  }
  assert.equal(visibleDiff('+x' + tab + '= 1'), '+x' + nine + '= 1');
  assert.equal(visibleDiff('+ a = "office' + tab + '"'), '+ a = "office' + nine + '"');
  assert.equal(visibleDiff('+"' + bs + tab + '"'), '+"' + bs + bs + nine + '"');
  assert.equal(visibleDiff('+x' + tab + '\n+' + tab + 'y'), '+x' + nine + '\n+' + tab + 'y');
  // JSON text keeps the backslashes it has.
  assert.deepEqual(variableRows({added: [{key: 'k', new: JSON.stringify('a' + tab + 'b')}], removed: [], changed: []}),
    ['+ k = "a' + bs + 'tb"']);

  // An apply: keys, values, addresses and the digests shown whole.
  const manifest = '{"n' + cyr + 'me":"office' + vs + '"}';
  const address = 'aws_x.y["pr' + cyr + 'd"]';
  const apply = {id: 9, kind: 'apply', scope: {kind: 'apply', baseline_status: 'applied' + vs, destructive: true,
    revision: 'r' + cyr, schema: 's' + vs, counts: {create: 0, update: 0, replace: 0, delete: 1}},
    display: {manifest, baseline_manifest: null, address_text: 'delete ' + address + '\n'}};
  const applied = rendered(renderApply, apply);
  assert.ok(applied.includes('n' + bs + 'u0430me = "office' + bs + 'ufe0f"'), applied);
  assert.ok(applied.includes('delete aws_x.y["pr' + bs + 'u0430d"]'), applied);
  assert.ok(applied.includes('r' + bs + 'u0430') && applied.includes('s' + bs + 'ufe0f'), applied);
  printableOnly(applied);

  // Project names and headings.
  for (const kind of ['trust', 'apply']) {
    showJob(null);
    showJob({id: 1, kind, project: 'p' + cyr, reason: 'r', match_code: 'M', expires: 0, scope: {kind, project: 'p' + cyr}, display: {}});
    assert.ok(document.getElementById('jobheading').textContent.endsWith('p' + bs + 'u0430'));
  }
  showJob(null);

  // An address is refused for exactly what the daemon's scope::clean refuses,
  // so one it filed can be approved; whatever else it holds is shown escaped.
  let ui = 0, refused = 0;
  for (let cp = 0; cp <= 0x10ffff; cp += 1) {
    if (cp >= 0xd800 && cp <= 0xdfff || cp === 0x0a) continue;
    while (ui < R.unclean.length && R.unclean[ui][1] < cp) ui += 1;
    const unclean = ui < R.unclean.length && R.unclean[ui][0] <= cp;
    if (unclean) refused += 1;
    const read = parseAddressText('create a' + String.fromCodePoint(cp) + 'b\n');
    if ((read === null) !== unclean) assert.fail('address differs at U+' + cp.toString(16));
  }
  assert.ok(refused > 70, String(refused));
  const odd = 'a["x' + String.fromCharCode(0xa0) + vs + '"]';
  const filed = rendered(renderApply, {...apply, display: {...apply.display, address_text: 'delete ' + odd + '\n'}});
  assert.ok(filed.includes('delete a["x' + bs + 'u00a0' + bs + 'ufe0f"]'), filed);
  printableOnly(filed);

  // Injective: no two texts are shown alike. Every run of up to five of
  // these pieces, which hold characters, their own escapes, and what an
  // escape is made of.
  const pieces = [bs, 'u', 'U', 'fe0f', vs, '00e9', String.fromCharCode(0xe9), '{1f600}', String.fromCodePoint(0x1f600), '\n', '\t', 'x'];
  const views = {visibleDiff, key: t => ascii(t), prose: t => visible(t),
    value: t => variableRows({added: [{key: 'k', new: JSON.stringify(t)}], removed: [], changed: []})[0]};
  const seen = Object.fromEntries(Object.keys(views).map(n => [n, new Map()]));
  let all = [''], made = 0;
  for (let n = 0; n <= 5; n += 1) {
    for (const text of all) {
      for (const [name, view] of Object.entries(views)) {
        const out = view(text), other = seen[name].get(out);
        if (other !== undefined && other !== text) assert.fail(name + ' shows alike: ' + JSON.stringify([other, text, out]));
        seen[name].set(out, text);
      }
      made += 1;
    }
    if (n < 5) all = all.flatMap(t => pieces.map(p => t + p));
  }
  assert.ok(made > 250000, String(made));
  console.log('wide harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

#[test]
fn a_trust_and_an_apply_are_shown_in_printable_ascii() {
    let script = inline_script(PAGE);
    let rust = rust_side();
    let program = format!("{NODE_PRELUDE}\n{script}\nconst R = {rust};\n{WIDE_HARNESS}\n");
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipping: node is not runnable ({e}); the page's escaping was not checked");
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's trust and apply views failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("wide harness ok"));
}

#[test]
fn page_marks_file_boundaries_and_asks_for_both_digests() {
    let html = include_str!("../assets/approve.html");
    assert!(html.contains("startsWith('diff --git ')"));
    assert!(html.contains(".dfile"));
    assert!(html.contains("clean exports"));
    assert!(html.contains("candidate digest and the diff digest"));
}

const SIGNIN_HARNESS: &str = r#"
const assert = require('node:assert/strict');
(async () => {
  const at = id => document.getElementById(id);
  const hidden = {};
  for (const id of ['signin', 'pending', 'idle', 'windows', 'job']) {
    at(id).classList = {toggle(name, on) { hidden[id] = on; }, add() {}, remove() {}};
  }
  document.createElement = () => ({style: {}, classList: {toggle() {}, add() {}, remove() {}},
    append() {}, replaceChildren() {}, setAttribute() {}});
  let signedInNow = false;
  let synced = null;
  const sent = [];
  const state = {pending: {id: 1, host: 'web01', principal: 'p', public_key: 'k', ends_at: 0,
    match_code: 'M', nonce: 'n', requester: 'box', reason: 'r', fingerprint: 'f', created: 0, expires: 0},
    windows: [], enrolled: true};
  const reply = (status, body) => Promise.resolve({ok: status === 200, status, json: () => Promise.resolve(body)});
  globalThis.fetch = (path, options) => {
    sent.push([path, options]);
    if (path === '/api/signin/start') return reply(200, {sealed: 'S', options: {publicKey: {challenge: 'AAAA', allowCredentials: [{id: 'AAAA'}]}}});
    if (path === '/api/signin/finish') { signedInNow = true; return reply(200, {ends_at: 1}); }
    if (synced && ((options || {}).method || 'GET') === synced) return reply(403, {code: 'synced_credential', error: 'syncs'});
    if (!signedInNow) return reply(401, {code: 'signin_required', error: 'sign in to use this'});
    return reply(200, path === '/api/ledger' ? [] : state);
  };
  let asked = 0;
  navigator.credentials = {get: async () => { asked += 1; return {id: 'AAAA', rawId: new Uint8Array(3), type: 'public-key',
    response: {clientDataJSON: new Uint8Array(1), authenticatorData: new Uint8Array(1), signature: new Uint8Array(1)}}; }};

  await refresh();
  assert.equal(hidden.signin, false);
  assert.equal(hidden.pending, true);
  assert.equal(current, null);
  assert.equal(at('signintext').textContent, 'Sign in to see what is waiting.');
  assert.equal(asked, 0, 'no key is asked for until the button is pressed');

  await at('signinbtn').onclick();
  await refresh();
  assert.equal(asked, 1);
  const finish = sent.find(([path]) => path === '/api/signin/finish')[1];
  assert.equal(finish.headers['content-type'], 'application/json');
  assert.equal(JSON.parse(finish.body).sealed, 'S');
  assert.equal(hidden.signin, true);
  assert.equal(current.id, 1);

  synced = 'POST';
  await assert.rejects(api('/api/approve/finish', {}), /syncs/);
  assert.equal(hidden.signin, true, 'a refused key ends no session');
  assert.equal(current.id, 1);
  synced = 'GET';
  await refresh();
  assert.equal(hidden.signin, false, 'a session whose device is refused has ended');
  assert.equal(current, null);
  synced = null;
  await refresh();
  assert.equal(hidden.signin, true);

  signedInNow = false;
  await refresh();
  assert.equal(at('signintext').textContent, 'Your session has ended. Sign in again.');
  await refresh();
  assert.equal(at('signintext').textContent, 'Your session has ended. Sign in again.', 'a later poll keeps it');
  assert.equal(hidden.signin, false);
  assert.equal(hidden.pending, true);
  assert.equal(hidden.windows, true);
  assert.equal(current, null);
  const before = sent.length;
  await at('approve').onclick();
  assert.equal(sent.length, before, 'nothing that left the screen can be approved');
  console.log('signin harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

/// A daemon with sign-in on answers 401: the page takes what it showed off
/// the screen and offers to sign in, and asks for no key until told to.
#[test]
fn the_page_signs_in_on_a_tap_and_says_when_the_session_has_ended() {
    let script = inline_script(PAGE);
    for id in ["signin", "signintext", "signinbtn", "signinstatus"] {
        assert!(PAGE.contains(&format!("id=\"{id}\"")), "{id}");
    }
    let program = format!("{NODE_PRELUDE}\n{script}\n{SIGNIN_HARNESS}\n");
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipping: node is not runnable ({e}); the page's sign-in was not checked");
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's sign-in failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("signin harness ok"));
}

/// The verified caller's name is data: it is shown as text, beside what the
/// requester says of itself, and can make no markup.
const CALLER_HARNESS: &str = r#"
const assert = require('node:assert/strict');
(async () => {
  const at = id => document.getElementById(id);
  const HOSTILE = '<img src=x onerror=alert(1)>\u202e';
  const hidden = {};
  for (const id of ['callerlabel', 'caller', 'jobcallerlabel', 'jobcaller']) {
    at(id).classList = {toggle(name, on) { hidden[id] = on; }, add() {}, remove() {}};
  }
  let history = [];
  at('ledger').replaceChildren = (...items) => { history = items; };
  document.createElement = () => {
    const made = [];
    return {style: {}, made, classList: {toggle() {}, add() {}, remove() {}},
      append(...c) { made.push(...c); }, replaceChildren() {}, setAttribute() {}};
  };
  const pending = caller => ({id: 1, host: 'web01', principal: 'p', public_key: 'k', ends_at: 0,
    match_code: 'M', nonce: 'n', requester: 'box', reason: 'r', fingerprint: 'f', created: 0, expires: 0,
    ...(caller === undefined ? {} : {caller})});
  let state = {pending: pending(HOSTILE), windows: [], enrolled: true};
  const entry = {at: 0, kind: 'requested', host: 'web01', id: 1, caller: HOSTILE};
  globalThis.fetch = path => Promise.resolve({ok: true,
    json: () => Promise.resolve(path === '/api/ledger' ? [{...entry}] : state)});
  await refresh();
  const shown = visible(HOSTILE);
  assert.ok(!shown.includes('\u202e'));
  assert.equal(at('caller').textContent, shown);
  assert.equal(at('requester').textContent, 'box');
  assert.equal(hidden.caller, false);
  assert.equal(hidden.callerlabel, false);
  for (const id of ['caller', 'requester']) assert.equal(at(id).innerHTML, undefined);
  const line = history[0].made[1];
  assert.ok(line.textContent.endsWith(' (signed by ' + shown + ')'), line.textContent);
  assert.equal(line.innerHTML, undefined);

  state = {pending: pending(undefined), windows: [], enrolled: true};
  delete entry.caller;
  await refresh();
  assert.equal(hidden.caller, true);
  assert.equal(at('caller').textContent, '');
  assert.ok(!history[0].made[1].textContent.includes('signed by'));
  delete entry.id;
  entry.kind = 'outcome_unknown';
  await refresh();
  assert.equal(history[0].made[1].textContent, 'outcome unknown web01');

  showJob({id: 3, kind: 'future', reason: 'r', match_code: 'M', expires: 0, requester: 'box',
    caller: HOSTILE, scope: {kind: 'future'}});
  assert.equal(at('jobcaller').textContent, shown);
  assert.equal(hidden.jobcaller, false);
  console.log('caller harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

#[test]
fn the_page_shows_a_caller_as_text() {
    let script = inline_script(PAGE);
    for id in ["caller", "jobcaller", "callerlabel", "jobcallerlabel"] {
        assert!(PAGE.contains(&format!("id=\"{id}\"")), "{id}");
    }
    let program = format!("{NODE_PRELUDE}\n{script}\n{CALLER_HARNESS}\n");
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipping: node is not runnable ({e}); the page's caller was not checked");
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's caller view failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("caller harness ok"));
}

/// An attest request holds the one slot, so the page says that one is
/// waiting and can decline it (final security review, S2). It cannot approve
/// one.
const ATTEST_HARNESS: &str = r#"
const assert = require('node:assert/strict');
(async () => {
  const at = id => document.getElementById(id);
  const hidden = {};
  for (const id of ['signin', 'pending', 'idle', 'windows', 'job', 'attest', 'attestcallerlabel', 'attestcaller']) {
    at(id).classList = {toggle(name, on) { hidden[id] = on; }, add() {}, remove() {}};
  }
  const bs = String.fromCharCode(92), vs = String.fromCharCode(0xfe0f), cyr = String.fromCharCode(0x430);
  const attest = {id: 12, service: 'b' + cyr + 'rd', description: 'd', fields: [{key: 'k', value: 'v'}], service_nonce: 's',
    nonce: 'n', match_code: 'M', requester: 'box' + vs, caller: 'agent' + cyr, reason: 'gr' + cyr + 'nt' + bs, created: 0, expires: 0};
  let state = {pending: null, job: null, attest, windows: [], enrolled: 1};
  const sent = [];
  globalThis.fetch = (path, options) => {
    sent.push([path, options]);
    return Promise.resolve({ok: true, status: 200, json: () => Promise.resolve(path === '/api/ledger' ? [] : state)});
  };
  await refresh();
  assert.equal(hidden.attest, false);
  assert.equal(hidden.idle, true, 'not also "No request is waiting"');
  assert.equal(at('attestservice').textContent, 'Attest request from b' + bs + 'u0430rd');
  assert.equal(at('attestreason').textContent, 'gr' + bs + 'u0430nt' + bs + bs);
  assert.equal(at('attestrequester').textContent, 'box' + bs + 'ufe0f');
  assert.equal(at('attestcaller').textContent, 'agent' + bs + 'u0430');
  assert.equal(hidden.attestcaller, false);

  sent.length = 0;
  await at('attestdecline').onclick();
  assert.equal(sent[0][0], '/api/decline');
  assert.deepEqual(JSON.parse(sent[0][1].body), {id: 12});
  assert.equal(at('atteststatus').textContent, 'Declined.');
  assert.ok(sent.every(([path]) => !path.startsWith('/api/approve')));

  state = {pending: null, job: null, windows: [], enrolled: 1};
  await refresh();
  assert.equal(hidden.attest, true);
  assert.equal(hidden.idle, false);
  sent.length = 0;
  await at('attestdecline').onclick();
  assert.equal(sent.length, 0, 'nothing that left the screen can be declined');

  state = {pending: null, job: null, attest, windows: [], enrolled: 1};
  await refresh();
  signedOut();
  assert.equal(hidden.attest, true);
  sent.length = 0;
  await at('attestdecline').onclick();
  assert.equal(sent.length, 0);
  console.log('attest harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

#[test]
fn the_page_shows_a_waiting_attest_request_and_can_only_decline_it() {
    let script = inline_script(PAGE);
    assert!(PAGE.contains("Approve it in the phone app"));
    for id in ["attest", "attestservice", "attestreason", "attestdecline"] {
        assert!(PAGE.contains(&format!("id=\"{id}\"")), "{id}");
    }
    assert!(!PAGE.contains("id=\"attestapprove\""));
    let program = format!("{NODE_PRELUDE}\n{script}\n{ATTEST_HARNESS}\n");
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "skipping: node is not runnable ({e}); the page's attest card was not checked"
            );
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's attest card failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("attest harness ok"));
}

/// A verdict belongs to the request it was about. It is written on a line of
/// the page's own, which stays when the card goes, and nothing is left under
/// the next request's card, however late the daemon answers (seen in a real
/// browser, 2026-12-30).
const VERDICT_HARNESS: &str = r#"
const assert = require('node:assert/strict');
(async () => {
  const at = id => document.getElementById(id);
  const hidden = {};
  for (const id of ['signin', 'pending', 'idle', 'windows', 'job', 'attest', 'verdict']) {
    at(id).classList = {toggle(name, on) { hidden[id] = on; }, add() {}, remove() {}};
  }
  const ssh = (id, match, host) => ({id, host, principal: 'p', public_key: 'k', ends_at: 0, match_code: match,
    nonce: 'n', requester: 'box', reason: 'r', fingerprint: 'f', created: 0, expires: 0});
  const job = (id, match) => ({id, kind: 'future', project: 'net', nonce: 'n', reason: 'r', match_code: match,
    expires: 0, requester: 'box', scope: {kind: 'future'}});
  const attest = (id, match) => ({id, service: 'board', match_code: match, requester: 'box', reason: 'r', expires: 0});
  const idle = {pending: null, windows: [], enrolled: 1};
  let state = idle;
  let held = null;
  let hold = false;
  const reply = (status, body) => ({ok: status === 200, status, json: () => Promise.resolve(body)});
  const challenge = async p => {
    const text = 'shoephone-scope-v1\nhost=' + p.host + '\nprincipal=' + p.principal + '\nkey=' + p.public_key +
      '\nends_at=' + p.ends_at + '\nnonce=' + p.nonce + '\n';
    return b64u.enc(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  };
  globalThis.fetch = async path => {
    if (path === '/api/pending') return reply(200, state);
    if (path === '/api/ledger') return reply(200, []);
    if (path === '/api/approve/start') return reply(200, {publicKey: {challenge: await challenge(state.pending)}});
    if (path === '/api/approve/finish') return reply(200, {host: 'web01', ends_at: 0});
    if (hold) return new Promise(resolve => { held = resolve; });
    return reply(200, {});
  };
  navigator.credentials = {get: async () => ({id: 'AAAA', rawId: new Uint8Array(3), type: 'public-key',
    response: {clientDataJSON: new Uint8Array(1), authenticatorData: new Uint8Array(1), signature: new Uint8Array(1)}})};
  const line = () => hidden.verdict ? '' : at('verdict').textContent;
  const show = async s => { state = s; await refresh(); };
  // Press `button`, let the card move on to `next` while the daemon has not
  // answered, then let it answer.
  const late = async (button, next, status, body) => {
    hold = true;
    const pressed = at(button).onclick();
    while (!held) await new Promise(r => setImmediate(r));
    busy = false;
    await show(next);
    held(reply(status, body));
    held = null;
    hold = false;
    await pressed;
  };

  await show({...idle, pending: ssh(1, 'copper-turtle', 'web01')});
  await at('approve').onclick();
  assert.equal(line(), 'copper-turtle: approved, admin on web01 until ' + when(0));
  await show(idle);
  assert.equal(line(), 'copper-turtle: approved, admin on web01 until ' + when(0), 'it stays when the card goes');
  await show({...idle, pending: ssh(2, 'amber-fox', 'web02')});
  assert.equal(at('status').textContent, '', 'nothing of the last request under this one');
  assert.equal(line(), '');

  await late('decline', {...idle, pending: ssh(3, 'red-owl', 'web03')}, 200, {});
  assert.equal(at('status').textContent, '');
  assert.equal(line(), 'amber-fox: declined, admin on web02');
  await late('decline', {...idle, pending: ssh(4, 'tin-hare', 'web04')}, 409, {error: 'too late' + String.fromCharCode(0x202e)});
  assert.equal(at('status').textContent, '');
  assert.equal(line(), 'red-owl: not declined, admin on web03: too late' + String.fromCharCode(92) + 'u202e');
  await show({...idle, pending: ssh(4, 'tin-hare', 'web04')});
  assert.notEqual(line(), '', 'no new request has appeared since');

  await show({...idle, job: job(5, 'jade-crow')});
  assert.equal(line(), '');
  await at('jobdecline').onclick();
  assert.equal(line(), 'jade-crow: declined, future net');
  await show({...idle, job: job(6, 'blue-ant')});
  assert.equal(at('jobstatus').textContent, '');
  assert.equal(line(), '');
  await late('jobdecline', {...idle, job: job(7, 'gray-eel')}, 200, {});
  assert.equal(at('jobstatus').textContent, '');
  assert.equal(line(), 'blue-ant: declined, future net');

  await show({...idle, attest: attest(8, 'pink-yak')});
  await at('attestdecline').onclick();
  assert.equal(line(), 'pink-yak: declined, attest request from board');
  await show({...idle, attest: attest(9, 'lime-bat')});
  assert.equal(at('atteststatus').textContent, '');
  await late('attestdecline', {...idle, attest: attest(10, 'navy-elk')}, 409, {error: 'gone'});
  assert.equal(at('atteststatus').textContent, '');
  assert.equal(line(), 'lime-bat: not declined, attest request from board: gone');

  signedOut();
  assert.equal(line(), '', 'it goes when the person signs out');
  assert.equal(at('verdict').textContent, '');
  await show({...idle, pending: ssh(11, 'cyan-ram', 'web05')});
  hold = true;
  const pressed = at('decline').onclick();
  while (!held) await new Promise(r => setImmediate(r));
  signedOut();
  held(reply(200, {}));
  await pressed;
  assert.equal(line(), '', 'nor does one that arrives afterwards come back');
  console.log('verdict harness ok');
})().catch(e => { console.error(e); process.exit(1); });
"#;

#[test]
fn a_verdict_stays_and_is_never_shown_as_the_next_requests() {
    let script = inline_script(PAGE);
    assert!(PAGE.contains("id=\"verdict\""));
    let program = format!("{NODE_PRELUDE}\n{script}\n{VERDICT_HARNESS}\n");
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipping: node is not runnable ({e}); the page's verdicts were not checked");
            return;
        }
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(program.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "the page's verdicts failed under node:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("verdict harness ok"));
}
