// ---- Validate and dedupe ----
// Turns the raw Wazuh alert into "facts". Everything in an alert can be influenced by an attacker
// (usernames and IPs come from log lines), so a value is only used if it passes a strict check.
// Returns no item for a repeat inside the dedupe window, which ends the execution quietly.
// One webhook call = one alert = one item.

// IP and account checks (classifyIp, classifyUser) come from iplib.js, inserted before this file.

const store = $getWorkflowStaticData('global');
store.seen = store.seen || {};
store.cache = store.cache || {};
const now = Date.now();

// An entry holds for DEDUPE_MINUTES once its message was delivered (handoff.js sets "delivered"), and only for
// PENDING_MINUTES before that: if Telegram fails, the next alert must get through.
const active = (v) => now - v.first <= (v.delivered ? DEDUPE_MINUTES : PENDING_MINUTES) * 60000;

// Forget entries nobody needs any more (kept for a second window, to report the hidden repeats) and stale cache entries
for (const [k, v] of Object.entries(store.seen)) {
  if (now - v.first > 2 * DEDUPE_MINUTES * 60000) delete store.seen[k];
}
for (const [k, v] of Object.entries(store.cache)) {
  if (now - v.fetched > CACHE_HOURS * 3600000) delete store.cache[k];
}

const body = $input.first().json.body ?? {};
const a = body.alert ?? {};
const d = a.data ?? {};
const win = d.win?.eventdata ?? {};
const ruleId = String(a.rule?.id ?? '');
const playbook = Object.keys(PLAYBOOKS).find((p) => PLAYBOOKS[p].rules.includes(ruleId)) ?? null;
const agentName = String(a.agent?.name ?? '').slice(0, 64);

const ip = classifyIp(d.srcip ?? win.ipAddress);
// Playbook B acts on the account that made the change (the "actor"); the added member is context
const user = classifyUser(playbook === 'B' ? win.subjectUserName : (d.srcuser ?? d.dstuser));

// What counts as "the same case". The same IP on another machine, or the same actor changing another group or
// adding another member, is a new event and must be reported.
const low = (v) => String(v ?? '').slice(0, 200).toLowerCase();
const key = JSON.stringify(
  playbook === 'A' ? ['A', low(ip?.value), low(agentName)]
    : playbook === 'B' ? ['B', low(user?.name), low(win.targetUserName), low(win.memberName ?? win.memberSid), low(agentName)]
      : ['-', ruleId, low(agentName)]);
const previous = store.seen[key];
if (previous && active(previous)) {
  previous.count += 1;
  return [];
}
store.seen[key] = { first: now, count: 1, delivered: false };

const cached = ip?.valid && ip.public ? store.cache[ip.value] : undefined;
const facts = {
  playbook,
  playbook_name: playbook ? PLAYBOOKS[playbook].name : 'Not mapped to a playbook (report only)',
  alert: {
    id: String(a.id ?? '').slice(0, 40),
    rule_id: ruleId,
    rule_level: Number(a.rule?.level ?? 0),
    description: String(a.rule?.description ?? '').slice(0, 300),
    timestamp: String(a.timestamp ?? '').slice(0, 40),
    mitre: (a.rule?.mitre?.id ?? []).slice(0, 5).map((x) => String(x).slice(0, 20)),
  },
  agent: {
    id: String(a.agent?.id ?? '').slice(0, 8),
    name: agentName,
    critical: CRITICAL_AGENTS.includes(agentName),
  },
  ip,
  user,
  member: playbook === 'B' ? String(win.memberName ?? '').slice(0, 200) : null,
  group: playbook === 'B' ? String(win.targetUserName ?? '').slice(0, 64) : null,
  intel: cached ? { ...cached.intel, cached: true } : null,
  lookup: playbook === 'A' && !!ip?.valid && ip.public && !cached,
  dedupe_key: key,
  hidden_repeats: previous ? previous.count - 1 : 0,   // since the last message about this case
  sent_at: String(body.sent_at ?? '').slice(0, 40),
  received_at: new Date(now).toISOString(),
};
return [{ json: facts }];
