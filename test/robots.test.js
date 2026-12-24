import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { crawlerPolicy, parseGroups, shadowedGroups, driftedGroups, groupFor, pathAllowed, rootAllowed, starGroup, ruleMatches, decide, AGENTS } from "../src/robots.js";

const fx = (n) => readFileSync(new URL("./fixtures/" + n, import.meta.url), "utf8");

test("parses consecutive user-agent lines into one group (RFC 9309)", () => {
  const g = parseGroups("User-agent: a\nUser-agent: b\nDisallow: /x\n\nUser-agent: c\nAllow: /");
  assert.equal(g.length, 2);
  assert.deepEqual(g[0].uas, ["a", "b"]);
  assert.deepEqual(g[0].rules, [{ allow: false, path: "/x" }]);
});

test("most specific matching group wins; * is the fallback", () => {
  const g = parseGroups("User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\nAllow: /");
  assert.equal(groupFor(g, "GPTBot").named, true);
  assert.equal(groupFor(g, "Bingbot").named, false);
  assert.equal(pathAllowed(groupFor(g, "GPTBot").group, "/anything"), true);
  assert.equal(pathAllowed(groupFor(g, "Bingbot").group, "/anything"), false);
});

test("longest rule wins; Allow beats Disallow at equal length", () => {
  const g = parseGroups("User-agent: *\nDisallow: /a\nAllow: /a/b\n");
  const grp = groupFor(g, "x").group;
  assert.equal(pathAllowed(grp, "/a/c"), false);
  assert.equal(pathAllowed(grp, "/a/b/c"), true);
  const g2 = parseGroups("User-agent: *\nDisallow: /a\nAllow: /a\n");
  assert.equal(pathAllowed(groupFor(g2, "x").group, "/a"), true);
});

test("naming an agent in its own group SHADOWS every * rule for it", () => {
  const t = "User-agent: *\nDisallow: /wp-admin/\nDisallow: /feed/\n\nUser-agent: GPTBot\nAllow: /\n";
  const p = crawlerPolicy(t, false, "/wp-admin/");
  assert.equal(p.shadowed_groups, 1);
  assert.deepEqual(p.shadowed[0], { uas: ["gptbot"], missing: ["/wp-admin/", "/feed/"], missing_count: 2, declares_own_rules: false });
  const gpt = p.agents.find((a) => a.ua === "GPTBot");
  assert.equal(gpt.allowed, true, "GPTBot reaches /wp-admin/ because its own group has no Disallow");
  assert.equal(gpt.rules_shadowed, true);
  const oai = p.agents.find((a) => a.ua === "OAI-SearchBot");
  assert.equal(oai.allowed, false, "an unnamed agent still falls under *");
});

test("a named group that repeats the * disallows is not shadowed", () => {
  const t = "User-agent: *\nDisallow: /wp-admin/\n\nUser-agent: GPTBot\nDisallow: /wp-admin/\nAllow: /\n";
  assert.equal(shadowedGroups(parseGroups(t)).length, 0);
});

test("no file / unreadable file is reported as unmeasured, never as a policy", () => {
  assert.equal(crawlerPolicy("", false).measured, false);
  assert.equal(crawlerPolicy("<html>challenge</html>", true).measured, false);
});

// The recorded names catch a lost agent. A new one needs one step: add it to the table, then npm run facts.
test("the agent table holds every recorded name and no duplicates", () => {
  const recorded = JSON.parse(fx("agent-names.json")).agents;
  assert.ok(recorded.length > 100, "the recorded list itself was not emptied");
  assert.deepEqual(AGENTS.map((a) => a[0]).filter((n) => !recorded.includes(n)), [], "new names: run npm run facts");
  assert.deepEqual(recorded.filter((n) => !AGENTS.some((a) => a[0] === n)), [], "names lost from the table");
  assert.equal(new Set(AGENTS.map((a) => a[0].toLowerCase())).size, AGENTS.length);
});

for (const d of ["crawlcheck.io", "terrariumstation.com"]) {
  test("parity with the production scanner: " + d, () => {
    const expected = JSON.parse(fx(d + ".expected.json"));
    const got = crawlerPolicy(fx(d + ".robots.txt"), false, expected.path);
    assert.equal(got.groups, expected.groups);
    assert.equal(got.shadowed_groups, expected.shadowed_groups);
    // Every agent in the capture must be here with the same answer. An agent added since has no captured answer yet.
    for (const b of expected.agents) {
      const a = got.agents.find((x) => x.ua === b.ua);
      assert.ok(a, "agent " + b.ua + " is missing");
      assert.deepEqual({ ua: a.ua, allowed: a.allowed, allowed_root: a.allowed_root, named: a.named, rules_shadowed: a.rules_shadowed },
        { ua: b.ua, allowed: b.allowed, allowed_root: b.allowed_root, named: b.named, rules_shadowed: b.rules_shadowed }, "agent " + a.ua);
    }
  });
}

// build 0.3.1 — the documented call pathAllowed(groupFor(groups, ua), path)
// threw "g.rules is not iterable" because groupFor returns an envelope.
test("pathAllowed/rootAllowed accept the groupFor envelope", () => {
  const groups = parseGroups("User-agent: GPTBot\nDisallow: /wp-admin/\nUser-agent: *\nAllow: /");
  const env = groupFor(groups, "GPTBot");
  assert.equal(pathAllowed(env, "/wp-admin/"), false);
  assert.equal(pathAllowed(env, "/"), true);
  assert.equal(rootAllowed(env), true);
  assert.equal(pathAllowed(env.group, "/wp-admin/"), false, "bare group still works");
});
test("no matching group and no * must not throw", () => {
  const env = groupFor(parseGroups("User-agent: Bingbot\nDisallow: /"), "GPTBot");
  assert.equal(env.group, null);
  assert.equal(pathAllowed(env, "/"), true);
  assert.equal(rootAllowed(env), true);
  assert.equal(pathAllowed(null, "/"), true);
  assert.equal(rootAllowed(undefined), true);
});
test("crawlerPolicy is unchanged by the unwrap", () => {
  const txt = "User-agent: GPTBot\nDisallow: /wp-admin/\nUser-agent: *\nAllow: /";
  const groups = parseGroups(txt);
  const pol = crawlerPolicy(txt, false, "/wp-admin/");
  for (const a of pol.agents) assert.equal(a.allowed, pathAllowed(groupFor(groups, a.ua), "/wp-admin/"), a.ua);
});

// 0.6.0 — RFC 9309 matching, as production has done since 2026-09-30.
test("`Disallow: /` + `Allow: /$` opens the homepage and nothing else", () => {
  const g = starGroup(parseGroups("User-agent: *\nDisallow: /\nAllow: /$\n"));
  assert.equal(rootAllowed(g), true, "the 0.5 reader stripped nothing from /$ and read the whole site closed");
  assert.equal(pathAllowed(g, "/"), true);
  assert.equal(pathAllowed(g, "/about"), false);
});

test("`*` matches anywhere in the rule, not only at the end", () => {
  const g = starGroup(parseGroups("User-agent: *\nDisallow: /*?add-to-cart=\nDisallow: /*/private/\n"));
  assert.equal(pathAllowed(g, "/shop/?add-to-cart=12"), false);
  assert.equal(pathAllowed(g, "/shop/"), true);
  assert.equal(pathAllowed(g, "/a/private/x"), false);
  assert.equal(pathAllowed(g, "/private/x"), true, "the 0.5 reader read /*/private/ as the prefix //private/");
});

test("a trailing `$` anchors the end; elsewhere `$` and `.` are literal", () => {
  assert.equal(ruleMatches("/*.pdf$", "/files/a.pdf"), true);
  assert.equal(ruleMatches("/*.pdf$", "/files/a.pdf?dl=1"), false);
  assert.equal(ruleMatches("/a.b", "/aXb"), false);
  assert.equal(ruleMatches("/$x", "/$x/y"), true);
});

test("longest match wins, and an equal-length tie goes to Allow", () => {
  assert.deepEqual(decide([{ path: "/a", allow: false }, { path: "/a/b", allow: true }], "/a/b/c"), { allowed: true, rule: "/a/b" });
  assert.deepEqual(decide([{ path: "/p", allow: false }, { path: "/p", allow: true }], "/p"), { allowed: true, rule: "/p" });
  assert.deepEqual(decide([], "/x"), { allowed: true, rule: null });
});

// 0.6.1 — RFC 9309 group selection. Googlebot used to match a Googlebot-News
// group (the general crawler obeyed the specific one), versioned tokens could
// miss, and two groups naming one token were not combined.
test("groupFor: specific token never captures the general crawler", () => {
  const g = parseGroups("User-agent: Googlebot-News\nDisallow: /\n\nUser-agent: *\nAllow: /\n");
  assert.equal(groupFor(g, "Googlebot").named, false);
  assert.equal(pathAllowed(groupFor(g, "Googlebot"), "/x"), true);
  assert.equal(pathAllowed(groupFor(g, "Googlebot-News"), "/x"), false);
});
test("groupFor: Googlebot-News falls back to Googlebot, not *", () => {
  const g = parseGroups("User-agent: Googlebot\nDisallow: /private\n\nUser-agent: *\nDisallow: /\n");
  assert.equal(groupFor(g, "Googlebot-News").named, true);
  assert.equal(pathAllowed(groupFor(g, "Googlebot-News"), "/news"), true);
  assert.equal(pathAllowed(groupFor(g, "Googlebot-News"), "/private/a"), false);
});
test("groupFor: Google-InspectionTool and CloudVertexBot obey the Googlebot group", () => {
  const g = parseGroups("User-agent: Googlebot\nAllow: /\n\nUser-agent: *\nDisallow: /\n");
  for (const ua of ["Google-InspectionTool", "Google-CloudVertexBot"]) {
    assert.equal(groupFor(g, ua).named, true, ua);
    assert.equal(pathAllowed(groupFor(g, ua), "/"), true, ua);
  }
  const own = parseGroups("User-agent: Googlebot\nAllow: /\n\nUser-agent: Google-InspectionTool\nDisallow: /\n");
  assert.equal(pathAllowed(groupFor(own, "Google-InspectionTool"), "/"), false);
});
test("groupFor: version suffix is ignored", () => {
  const g = parseGroups("User-agent: GPTBot/1.1\nDisallow: /\n\nUser-agent: *\nAllow: /\n");
  assert.equal(groupFor(g, "GPTBot").named, true);
  assert.equal(pathAllowed(groupFor(g, "GPTBot"), "/"), false);
});
test("groupFor: groups naming the same token are combined", () => {
  const g = parseGroups("User-agent: GPTBot\nDisallow: /a\n\nUser-agent: *\nAllow: /\n\nUser-agent: gptbot\nDisallow: /b\n");
  const m = groupFor(g, "GPTBot");
  assert.equal(pathAllowed(m, "/a/1"), false);
  assert.equal(pathAllowed(m, "/b/1"), false);
  assert.equal(pathAllowed(m, "/c"), true);
});
test("groupFor: no group and no * still returns a usable envelope", () => {
  const m = groupFor(parseGroups("User-agent: Bingbot\nDisallow: /\n"), "GPTBot");
  assert.equal(m.group, null); assert.equal(m.named, false);
  assert.equal(pathAllowed(m, "/"), true);
});

// 0.6.3: Google's AdsBot ignores the wildcard group; only a group naming it applies (ported from production).
test("AdsBot-Google is not bound by a * group, and is bound by its own", () => {
  const star = crawlerPolicy("User-agent: *\nDisallow: /", false, "/").agents.find((a) => a.ua === "AdsBot-Google");
  assert.equal(star.allowed, true); assert.equal(star.named, false);
  const own = crawlerPolicy("User-agent: *\nAllow: /\nUser-agent: AdsBot-Google\nDisallow: /", false, "/").agents.find((a) => a.ua === "AdsBot-Google");
  assert.equal(own.allowed, false); assert.equal(own.named, true);
  const other = crawlerPolicy("User-agent: *\nDisallow: /", false, "/").agents.find((a) => a.ua === "GPTBot");
  assert.equal(other.allowed, false);
});

// Google documents the same for AdSense and APIs-Google: "The global user agent (*) is ignored."
for (const ua of ["Mediapartners-Google", "APIs-Google"]) {
  test(ua + " is not bound by a * group, and is bound by its own", () => {
    const star = crawlerPolicy("User-agent: *\nDisallow: /", false, "/").agents.find((a) => a.ua === ua);
    assert.equal(star.allowed, true); assert.equal(star.named, false);
    const own = crawlerPolicy("User-agent: *\nAllow: /\nUser-agent: " + ua + "\nDisallow: /", false, "/").agents.find((a) => a.ua === ua);
    assert.equal(own.allowed, false); assert.equal(own.named, true);
  });
}

test("groupFor: Bingbot follows an msnbot group when the file has none for bingbot", () => {
  const legacy = parseGroups("User-agent: msnbot\nDisallow: /private/\n\nUser-agent: *\nDisallow: /\n");
  assert.equal(pathAllowed(groupFor(legacy, "bingbot"), "/"), true);
  assert.equal(pathAllowed(groupFor(legacy, "bingbot"), "/private/x"), false);
  // an old "block msnbot" rule blocks Bingbot too
  assert.equal(pathAllowed(groupFor(parseGroups("User-agent: msnbot\nDisallow: /\n\nUser-agent: *\nAllow: /\n"), "bingbot"), "/"), false);
  // a group written for bingbot wins over the msnbot one
  const own = parseGroups("User-agent: bingbot\nDisallow: /a/\n\nUser-agent: msnbot\nDisallow: /\n");
  assert.equal(pathAllowed(groupFor(own, "bingbot"), "/b"), true);
  // the fallback never reaches another crawler
  assert.equal(pathAllowed(groupFor(parseGroups("User-agent: msnbot\nDisallow: /\n"), "Googlebot"), "/"), true);
});

// A named group that answers a `*` Disallow with an Allow for the same path has made a stated exception.
const SHADOW_BASE = "User-agent: *\nDisallow: /r/\nDisallow: /backup/\n\n";
test("a named group that silently leaves out a * Disallow is still reported", () => {
  const s = shadowedGroups(parseGroups(SHADOW_BASE + "User-agent: Googlebot\nAllow: /\nDisallow: /backup/\n"));
  assert.equal(s.length, 1); assert.deepEqual(s[0].missing, ["/r/"]);
  assert.equal(shadowedGroups(parseGroups(SHADOW_BASE + "User-agent: GPTBot\nAllow: /\n")).length, 1, "Allow: / excuses nothing");
  assert.equal(shadowedGroups(parseGroups(SHADOW_BASE + "User-agent: Googlebot\nAllow: /r/x\nDisallow: /backup/\n")).length, 1, "an Allow for a different path does not excuse");
});
test("an Allow for exactly the * Disallow path is a stated exception, not shadowing", () => {
  assert.equal(shadowedGroups(parseGroups(SHADOW_BASE + "User-agent: Googlebot\nAllow: /\nAllow: /r/\nDisallow: /backup/\n")).length, 0);
});
test("crawlcheck.io's robots.txt (as served 2026-12-15) reports no shadowed group", () => {
  const txt = readFileSync(new URL("./fixtures/crawlcheck.io.robots-2026-12-15.txt", import.meta.url), "utf8");
  assert.deepEqual(shadowedGroups(parseGroups(txt)).map((g) => g.uas), []);
});
test("crawlcheck.io's live robots.txt reports no shadowed group", { skip: !process.env.CC_LIVE }, async () => {
  const txt = await (await fetch("https://crawlcheck.io/robots.txt")).text();
  assert.deepEqual(shadowedGroups(parseGroups(txt)).map((g) => g.uas), []);
});

// The other direction: a named group that closes a folder `*` keeps an Allow exception open in.
const DRIFT_STAR = "User-agent: *\nAllow: /\nAllow: /assets/css/\nDisallow: /assets/\nDisallow: /admin/\n\n";
test("a named group that drops a * Allow exception is reported as drift", () => {
  const d = driftedGroups(parseGroups(DRIFT_STAR + "User-agent: Googlebot\nAllow: /\nDisallow: /assets/\nDisallow: /admin/\n"));
  assert.equal(d.length, 1);
  assert.deepEqual(d[0].uas, ["googlebot"]);
  assert.deepEqual(d[0].blocked, [{ path: "/assets/css/", closed_by: "/assets/" }]);
  assert.deepEqual(d[0].add, ["Allow: /assets/css/"]);
  // the same file is NOT shadowing: every * Disallow is repeated
  assert.equal(shadowedGroups(parseGroups(DRIFT_STAR + "User-agent: Googlebot\nAllow: /\nDisallow: /assets/\nDisallow: /admin/\n")).length, 0);
});
test("drift: silent when the named group repeats the Allow, inherits *, refuses the whole site, or is unknown", () => {
  assert.equal(driftedGroups(parseGroups(DRIFT_STAR + "User-agent: Googlebot\nAllow: /assets/css/\nDisallow: /assets/\n")).length, 0, "repeats the Allow");
  assert.equal(driftedGroups(parseGroups(DRIFT_STAR)).length, 0, "no named group");
  assert.equal(driftedGroups(parseGroups(DRIFT_STAR + "User-agent: GPTBot\nDisallow: /\n")).length, 0, "whole-site refusal is deliberate");
  const u = driftedGroups(parseGroups(DRIFT_STAR + "User-agent: SomeUnknownBot\nDisallow: /assets/\n"));
  assert.equal(u.length, 0); assert.equal(u.unrecognised_groups, 1);
  assert.equal(driftedGroups(parseGroups("User-agent: *\nAllow: /\nDisallow: /assets/\n\nUser-agent: Googlebot\nDisallow: /assets/\n")).length, 0, "Allow: / is not an exception");
  assert.equal(driftedGroups(parseGroups("User-agent: Googlebot\nDisallow: /assets/\n")).length, 0, "no * group");
});
test("drift: a named group that does not close the folder is not reported", () => {
  assert.equal(driftedGroups(parseGroups(DRIFT_STAR + "User-agent: Googlebot\nDisallow: /admin/\n")).length, 0);
});
test("drift: wildcard Allow exceptions are tested on the path they open", () => {
  const d = driftedGroups(parseGroups("User-agent: *\nDisallow: /assets/\nAllow: /assets/*.css$\n\nUser-agent: bingbot\nDisallow: /assets/\n"));
  assert.equal(d.length, 1); assert.equal(d[0].blocked[0].path, "/assets/*.css$");
});
test("crawlerPolicy carries drift and marks the affected agents", () => {
  const p = crawlerPolicy(DRIFT_STAR + "User-agent: Googlebot\nAllow: /\nDisallow: /assets/\n", false, "/assets/css/site.css");
  assert.equal(p.drift_groups, 1);
  const gb = p.agents.find((a) => a.ua === "Googlebot"); const gpt = p.agents.find((a) => a.ua === "GPTBot");
  assert.equal(gb.rules_drifted, true); assert.equal(gb.allowed, false);
  assert.equal(gpt.rules_drifted, false); assert.equal(gpt.allowed, true);
});
test("real-world file: four named groups drop the two * Allow exceptions", () => {
  const d = driftedGroups(parseGroups(fx("robots-drift-sample.txt")));
  assert.deepEqual(d.map((g) => g.uas[0]), ["googlebot", "gptbot", "ahrefsbot", "mj12bot"]);
  d.forEach((g) => assert.equal(g.blocked_count, 2));
  assert.equal(shadowedGroups(parseGroups(fx("robots-drift-sample.txt"))).length, 0, "invisible to the shadowing check");
});

// 0.6.6: the exact pattern behind the fix. `*` keeps stylesheets open inside a closed folder; the
// Googlebot group repeats only the Disallow, so Googlebot alone is refused the CSS.
const WP_CSS = "User-agent: *\nAllow: /wp-content/*.css\nDisallow: /wp-content/\n\nUser-agent: Googlebot\nDisallow: /wp-content/\n";
test("drift: Googlebot repeats only `Disallow: /wp-content/` and loses `Allow: /wp-content/*.css`", () => {
  const d = driftedGroups(parseGroups(WP_CSS));
  assert.equal(d.length, 1);
  assert.deepEqual(d[0].uas, ["googlebot"]);
  assert.deepEqual(d[0].blocked, [{ path: "/wp-content/*.css", closed_by: "/wp-content/" }]);
  assert.deepEqual(d[0].add, ["Allow: /wp-content/*.css"]);
  assert.equal(shadowedGroups(parseGroups(WP_CSS)).length, 0, "every * Disallow is repeated, so the shadowing check alone is silent");
  const p = crawlerPolicy(WP_CSS, false, "/wp-content/themes/site/style.css");
  const gb = p.agents.find((a) => a.ua === "Googlebot"); const bing = p.agents.find((a) => a.ua === "bingbot");
  assert.equal(gb.allowed, false); assert.equal(gb.rules_drifted, true);
  assert.equal(bing.allowed, true, "an unnamed crawler falls under * and keeps the exception"); assert.equal(bing.rules_drifted, false);
  assert.equal(driftedGroups(parseGroups(WP_CSS + "Allow: /wp-content/*.css\n")).length, 0, "repeating the Allow clears it");
});
test("both directions in one file: a group can drop a * Disallow and a * Allow at once", () => {
  const t = "User-agent: *\nAllow: /wp-content/*.css\nDisallow: /wp-content/\nDisallow: /wp-admin/\n\nUser-agent: Googlebot\nDisallow: /wp-content/\n";
  const p = crawlerPolicy(t, false, "/wp-admin/");
  assert.deepEqual(p.shadowed.map((s) => [s.uas, s.missing]), [[["googlebot"], ["/wp-admin/"]]], "refuses less: /wp-admin/ is open to Googlebot");
  assert.deepEqual(p.drift.map((s) => [s.uas, s.blocked.map((b) => b.path)]), [[["googlebot"], ["/wp-content/*.css"]]], "refuses more: CSS is closed to Googlebot");
  const gb = p.agents.find((a) => a.ua === "Googlebot");
  assert.equal(gb.rules_shadowed, true); assert.equal(gb.rules_drifted, true);
});
test("drift and shadowing combine every group naming the same crawler (RFC 9309 2.2.1)", () => {
  const split = "User-agent: *\nAllow: /wp-content/*.css\nDisallow: /wp-content/\n\nUser-agent: Googlebot\nDisallow: /wp-content/\n\nUser-agent: googlebot/2.1\nAllow: /wp-content/*.css\n";
  assert.equal(driftedGroups(parseGroups(split)).length, 0, "the Allow sits in a second Googlebot group");
  const twice = WP_CSS + "\nUser-agent: Googlebot\nDisallow: /tmp/\n";
  assert.equal(driftedGroups(parseGroups(twice)).length, 1, "one crawler is reported once");
  const sh = "User-agent: *\nDisallow: /a/\nDisallow: /b/\n\nUser-agent: GPTBot\nDisallow: /a/\n\nUser-agent: GPTBot\nDisallow: /b/\n";
  assert.equal(shadowedGroups(parseGroups(sh)).length, 0, "the two GPTBot groups together repeat both * disallows");
});
test("shadowing is judged by decision: the group's own Allow can reopen a path its Disallow covers", () => {
  const s = shadowedGroups(parseGroups("User-agent: *\nDisallow: /wp-admin/\n\nUser-agent: GPTBot\nDisallow: /\nAllow: /wp\n"));
  assert.equal(s.length, 1, "`Allow: /wp` outranks `Disallow: /`, so /wp-admin/ is open to GPTBot");
  assert.deepEqual(s[0].missing, ["/wp-admin/"]);
  assert.equal(shadowedGroups(parseGroups("User-agent: *\nDisallow: /wp-admin/\n\nUser-agent: GPTBot\nDisallow: /\n")).length, 0, "`Disallow: /` covers it");
});
test("drift: a wildcard exception is caught when the group closes only part of the folder", () => {
  const d = driftedGroups(parseGroups("User-agent: *\nAllow: /assets/*.css\nDisallow: /assets/\n\nUser-agent: Googlebot\nDisallow: /assets/x/\n"));
  assert.equal(d.length, 1);
  assert.deepEqual(d[0].blocked, [{ path: "/assets/*.css", closed_by: "/assets/x/" }]);
});

// 0.6.7: every crawler in a group is listed and flagged (the list was cut at 6).
const EIGHT = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User", "Claude-SearchBot", "PerplexityBot", "Perplexity-User"];
test("a group naming 8 crawlers lists and flags all 8, for shadowing and for drift", () => {
  const sh = crawlerPolicy("User-agent: *\nDisallow: /private/\n\n" + EIGHT.map((u) => "User-agent: " + u).join("\n") + "\nAllow: /\n", false, "/");
  assert.equal(sh.shadowed[0].uas.length, 8);
  assert.equal(sh.agents.filter((a) => a.rules_shadowed).length, 8);
  assert.equal(sh.shadowed_agents, 8);
  const dr = crawlerPolicy("User-agent: *\nAllow: /wp-content/*.css\nDisallow: /wp-content/\n\n" + EIGHT.map((u) => "User-agent: " + u).join("\n") + "\nDisallow: /wp-content/\n", false, "/");
  assert.equal(dr.drift[0].uas.length, 8);
  assert.equal(dr.drift_agents, 8);
});

// 0.6.7: a `*` rule is also tested at a path inside it, so an exact-path Allow (`Allow: /$`) cannot hide it.
test("`* Disallow: /` + `Allow: /$`: an allowlist group is shadowed, the same as without `Allow: /$`", () => {
  const allow = "\nUser-agent: GPTBot\nAllow: /\n";
  const withHome = shadowedGroups(parseGroups("User-agent: *\nDisallow: /\nAllow: /$\n" + allow));
  const without = shadowedGroups(parseGroups("User-agent: *\nDisallow: /\n" + allow));
  assert.deepEqual(withHome.map((g) => [g.uas, g.missing]), [[["gptbot"], ["/"]]]);
  assert.deepEqual(withHome.map((g) => [g.uas, g.missing]), without.map((g) => [g.uas, g.missing]));
  assert.equal(shadowedGroups(parseGroups("User-agent: *\nDisallow: /\nAllow: /$\n\nUser-agent: GPTBot\nDisallow: /\nAllow: /$\n")).length, 0, "a group that repeats both lines is not shadowed");
  assert.equal(driftedGroups(parseGroups("User-agent: *\nDisallow: /\nAllow: /$\n\nUser-agent: GPTBot\nDisallow: /\n")).length, 0, "`Allow: /$` opens only the homepage; refusing the whole site is not drift");
});
test("an exact-path `*` Allow (`/checkout/$`) does not hide the `*` Disallow of the folder", () => {
  const s = shadowedGroups(parseGroups("User-agent: *\nDisallow: /checkout/\nAllow: /checkout/$\n\nUser-agent: Amazonbot\nDisallow: /other/\n"));
  assert.deepEqual(s.map((g) => [g.uas, g.missing]), [[["amazonbot"], ["/checkout/"]]], "/checkout/x is refused by * and admitted to Amazonbot");
  assert.equal(shadowedGroups(parseGroups("User-agent: *\nDisallow: /checkout/\nAllow: /checkout/$\n\nUser-agent: Amazonbot\nDisallow: /checkout/\n")).length, 0);
});
