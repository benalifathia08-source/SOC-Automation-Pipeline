// Offline test of the dedupe logic (n8n/code/validate.js and handoff.js) with n8n's functions replaced by stubs.
//
//   node tests/dedupe/run.js [another validate.js to compare]
const fs = require('node:fs');
const path = require('node:path');
const code = (f) => fs.readFileSync(path.join(__dirname, '../../n8n/code', f), 'utf8');
const validateFile = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf8') : code('validate.js');
const validate = new Function('$input', '$getWorkflowStaticData', 'Date', `${code('config.js')}\n${code('iplib.js')}\n${validateFile}`);
const handoff = new Function('$', '$getWorkflowStaticData', code('handoff.js'));

function pipeline() {
  let store = {}, now = Date.parse('2026-12-24T10:00:00Z');
  class Clock extends Date { constructor(...a) { super(...(a.length ? a : [now])); } static now() { return now; } }
  return {
    wait: (minutes) => { now += minutes * 60000; },
    // Returns the facts when a message would be sent, or null for a repeat. n8n stores the static data as JSON between runs.
    alert: (alert, telegramWorks = true) => {
      const out = validate({ first: () => ({ json: { body: { alert } } }) }, () => store, Clock);
      if (out.length && telegramWorks) handoff(() => ({ first: () => ({ json: out[0].json }) }), () => store);
      store = JSON.parse(JSON.stringify(store));
      return out.length ? out[0].json : null;
    },
  };
}
const ssh = (srcip, name = 'tools') => ({ rule: { id: '5712', level: 10 }, agent: { id: '006', name }, data: { srcip } });
const group = (actor, member, target = 'DnsAdmins') => ({ rule: { id: '100505', level: 14 }, agent: { id: '003', name: 'DC01' },
  data: { win: { eventdata: { subjectUserName: actor, memberName: member, targetUserName: target } } } });
const login = (srcip, dstuser = 'root', name = 'tools') => ({ rule: { id: '100112', level: 14 }, agent: { id: '006', name }, data: { srcip, dstuser } });
const ad = (id, eventdata) => ({ rule: { id, level: 12 }, agent: { id: '003', name: 'DC01' }, data: { win: { eventdata } } });
const IP = '8.8.8.8';

const tests = {
  'A: the same IP on the same machine is reported once': (p) => p.alert(ssh(IP)) && !p.alert(ssh(IP)),
  'A: the same IP on another machine is reported': (p) => p.alert(ssh(IP)) && p.alert(ssh(IP, 'web')),
  'A: the same IP is reported again after the window': (p) => { p.alert(ssh(IP)); p.wait(61); return p.alert(ssh(IP)); },
  'A: hidden repeats are counted in the next message': (p) => { p.alert(ssh(IP)); p.alert(ssh(IP)); p.alert(ssh(IP)); p.wait(61); return p.alert(ssh(IP))?.hidden_repeats === 2; },
  'A: after a failed Telegram message, a later alert gets through': (p) => { p.alert(ssh(IP), false); p.wait(6); return p.alert(ssh(IP)); },
  'A: a delivered message still holds after 6 minutes': (p) => { p.alert(ssh(IP)); p.wait(6); return !p.alert(ssh(IP)); },
  'B: the same change is reported once': (p) => p.alert(group('eve', 'CN=x')) && !p.alert(group('EVE', 'CN=x')),
  'B: the same actor adds a second member': (p) => p.alert(group('eve', 'CN=x')) && p.alert(group('eve', 'CN=y')),
  'B: the same actor changes a second group': (p) => p.alert(group('eve', 'CN=x')) && p.alert(group('eve', 'CN=x', 'Domain Admins')),
  'Break-in: a brute force just before does not hide it': (p) => p.alert(ssh(IP)) && p.alert(login(IP))?.breakin === true,
  'Break-in: it does not hide a later brute force': (p) => p.alert(login(IP)) && p.alert(ssh(IP)),
  'Break-in: the same login is reported once, a second account again': (p) => p.alert(login(IP)) && !p.alert(login(IP)) && p.alert(login(IP, 'bob')),
  'C: one spray with many victims is one message': (p) => p.alert(ad('100602', { ipAddress: '::ffff:192.168.145.130', targetUserName: 'a' })) && !p.alert(ad('100602', { ipAddress: '::ffff:192.168.145.130', targetUserName: 'b' })),
  'C: DCSync by a second account is reported': (p) => p.alert(ad('100631', { subjectUserName: 'eve' })) && p.alert(ad('100631', { subjectUserName: 'bob' })),
  'C: another technique from the same source is reported': (p) => p.alert(ad('100612', { ipAddress: '::ffff:192.168.145.130' })) && p.alert(ad('100620', { ipAddress: '::ffff:192.168.145.130' })),
  'Names cannot be built to look like another case': (p) => p.alert(group('eve', 'a","b')) && p.alert(group('eve', 'b', 'DnsAdmins","a')),
};
let failed = 0;
for (const [name, test] of Object.entries(tests)) {
  const ok = Boolean(test(pipeline()));
  if (!ok) failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
}
console.log(`\n${Object.keys(tests).length - failed}/${Object.keys(tests).length} passed`);
process.exitCode = failed ? 1 : 0;
