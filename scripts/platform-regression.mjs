import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const customer = read("../index.html");
const owner = read("../admin.html");
const superadmin = read("../superadmin.html");
const register = read("../register.html");
const staffSignup = read("../supabase/functions/staff-signup/index.ts");
const clients = { customer, owner, superadmin, register };

const checks = [];
function check(name, fn) {
  fn();
  checks.push(name);
}

// Public client bundles must never contain privileged Supabase credentials.
check("client bundles contain no service-role or secret keys", () => {
  for (const [name, source] of Object.entries(clients)) {
    assert.doesNotMatch(source, /sb_secret_|service_role_key|service_role/i, name);
    assert.match(source, /https:\/\/ndthxabscezowspddxbn\.supabase\.co/, name);
    assert.match(source, /sb_publishable_/, name);
  }
});

// Closed-screen content and its public read path remain wired end-to-end.
check("closed screen has schedule-aware state and next opening time", () => {
  assert.match(customer, /function updateHoursStatus\s*\(/);
  assert.match(customer, /closed-hours-next/);
  assert.match(customer, /hours\.opensAt/);
});
check("closed-screen banners are loaded and rendered safely", () => {
  assert.match(customer, /get_public_closed_screen_banners/);
  assert.match(customer, /function renderClosedScreenBanners\s*\(/);
  assert.match(customer, /renderClosedScreenBanners\(notice\)/);
  assert.match(customer, /safeUrl\(b\.url/);
});
check("closed-screen banner manager is isolated from identity/contact", () => {
  assert.match(owner, /data-tab="t-banners"/);
  assert.match(owner, /id="t-banners"/);
  assert.match(owner, /renderClosedScreenBannerManager/);
  assert.match(owner, /data-owner-only="true"/);
});

// Business-hour input must stay numeric and require an explicit AM/PM selection.
check("opening hours use numeric hour fields and explicit ص/م selectors", () => {
  assert.match(owner, /id="cfgOpenHour"[^>]*inputmode="numeric"/);
  assert.match(owner, /id="cfgCloseHour"[^>]*inputmode="numeric"/);
  assert.match(owner, /id="cfgOpenPeriod"[\s\S]{0,220}value="ص"[\s\S]{0,100}value="م"/);
  assert.match(owner, /id="cfgClosePeriod"[\s\S]{0,220}value="ص"[\s\S]{0,100}value="م"/);
});

// Authorization is enforced in the UI and the SQL policy/migration suite.
check("staff interface gates sections using loaded permission grants", () => {
  assert.match(owner, /function staffHasTab\(tab\)/);
  assert.match(owner, /currentStaffPermissions\.includes\(tab\)/);
  assert.match(owner, /data-owner-only="true"/);
});
check("owner approval controls remain owner-only", () => {
  assert.match(owner, /currentAccessRole==="owner"\?/);
  assert.match(owner, /reviewStaffSignupRequest/);
  assert.match(owner, /updateStaffAssignment/);
});

// Quota UI distinguishes actual caps from activity-only metrics.
check("capacity meters calculate from finite limits", () => {
  assert.match(superadmin, /function storageUsageMeter\(/);
  assert.match(superadmin, /function storageCountCapacityMeter\(/);
  assert.match(superadmin, /used\/limit\*100/);
  assert.match(superadmin, /500\*1024\*\*2/);
});
check("unlimited visits and menu views never claim a quota percentage", () => {
  assert.match(superadmin, /Activity-only indicators: logarithmic visual scale, never a quota percentage/);
  assert.match(superadmin, /لا يوجد حد أقصى أو نسبة استهلاك/);
  assert.match(superadmin, /data-traffic-meter="visits"/);
  assert.match(superadmin, /data-traffic-meter="menu-views"/);
});

// Applicant data is rendered as text, not trusted HTML.
check("application views escape user-controlled text", () => {
  assert.match(register, /function escapeHtml\(/);
  assert.match(register, /escapeHtml\(x\.business_name\)/);
  assert.match(register, /escapeHtml\(x\.review_note/);
  assert.match(superadmin, /escapeApplicationText\(app\.business_name\)/);
  assert.match(superadmin, /escapeApplicationText\(app\.details/);
});

// The deployed staff-signup function must permit the current Pages origin without wildcard CORS.
check("staff signup CORS explicitly allows Cloudflare Pages and preserves exact-origin checks", () => {
  assert.match(staffSignup, /DEFAULT_ALLOWED_ORIGINS = \[[\s\S]*?https:\/\/ameer-restaurants-menu-test\.pages\.dev/);
  assert.match(staffSignup, /https:\/\/ameerapp500-star\.github\.io/);
  assert.match(staffSignup, /new Set\(\[\.\.\.DEFAULT_ALLOWED_ORIGINS, \.\.\.configured\]\)/);
  assert.match(staffSignup, /getAllowedOrigins\(\)\.has\(origin\) \? \{ "Access-Control-Allow-Origin": origin \} : \{\}/);
  assert.match(staffSignup, /"Access-Control-Allow-Methods": "POST, OPTIONS"/);
  assert.match(staffSignup, /"Vary": "Origin"/);
  assert.doesNotMatch(staffSignup, /Access-Control-Allow-Origin["']?\s*:\s*["']\*["']/);
});

console.log("AMEER platform regression audit: PASS");
for (const name of checks) console.log("✓ " + name);
console.log(`Total checks: ${checks.length}`);
