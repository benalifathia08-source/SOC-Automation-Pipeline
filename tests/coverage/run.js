// Offline test of the whole intake logic, from Wazuh alert to message and offered action, with n8n's functions replaced by stubs.
//
//   node tests/coverage/run.js
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, '../..', f), 'utf8');
const first = (json) => ({ first: () => ({ json }) });
const { PLAYBOOKS } = new Function(`${read('n8n/code/config.js')}\nreturn { PLAYBOOKS };`)();
const validate = new Function('$input', '$getWorkflowStaticData', `${read('n8n/code/config.js')}\n${read('n8n/code/iplib.js')}\n${read('n8n/code/validate.js')}`);
const score = new Function('facts', `${read('scoring/score.js')}\nreturn score(facts);`);
const message = new Function('$input', read('n8n/code/message.js'));
const decision = new Function('$', '$input', `${read('n8n/code/config.js')}\n${read('n8n/code/iplib.js')}\n${read('n8n/code/decision.js')}`);

function run(id, level, agent, data) {
  const alert = { id: '1', rule: { id, level, description: 'test' }, agent: { id: agent === 'DC01' ? '003' : agent === 'tools' ? '006' : '007', name: agent }, data };
  const facts = validate(first({ body: { alert } }), () => ({}))[0].json;
  facts.intel = null;                                    // no reputation data: the worst case for the score
  return message(first({ ...facts, verdict: score(facts) }))[0].json;
}
const approve = (f) => decision(() => first(f), first({ data: { approved: true } }))[0].json;
const win = (eventdata) => ({ win: { eventdata } });

const forwarded = /^ALERT_RULES=(.+)$/m.exec(read('wazuh/deploy_manager.sh'))[1].trim().split(',').sort().join();
const breakin = run('100112', 14, 'tools', { srcip: '8.8.4.100', dstuser: 'root' });
const dcsync = run('100631', 14, 'DC01', win({ subjectUserName: 'eve' }));
const tests = {
  'Wazuh sends exactly the rules the playbooks use': forwarded === Object.values(PLAYBOOKS).flatMap((p) => p.rules).sort().join(),
  'Break-in: high, a block is offered': breakin.verdict.severity === 'high' && breakin.action.offer,
  'Break-in: the approval becomes a block of that address': approve(breakin).request?.target === '8.8.4.100',
  'Break-in: the title says so': breakin.text.includes('<b>Possible break-in over SSH</b>'),
  'Break-in: the message says what to do besides the block': breakin.text.includes('End the open sessions'),
  'Break-in from the lab network: loud message, no block': (() => { const r = run('100112', 14, 'tools', { srcip: '192.168.145.66', dstuser: 'root' }); return r.verdict.severity === 'high' && !r.silent && !r.action.offer; })(),
  'Break-in on a machine without blocks: no button that would fail': run('100112', 14, 'web', { srcip: '8.8.4.100', dstuser: 'root' }).action.offer === false,
  'DCSync: critical, names the source, no automatic action': dcsync.verdict.severity === 'critical' && dcsync.text.includes('eve') && !dcsync.action.offer,
  'DCSync: even a forged approval does nothing': approve(dcsync).request === null,
  'Every playbook C rule is at least high': PLAYBOOKS.C.rules.every((id) => ['high', 'critical'].includes(run(id, 10, 'WS01', win({ ipAddress: '::ffff:192.168.145.130' })).verdict.severity)),
  'Playbook B still offers to disable the account': run('100505', 14, 'DC01', win({ subjectUserName: 'eve', targetUserName: 'DnsAdmins', memberName: 'CN=x' })).action.offer,
  'HTML in an alert is escaped': run('100631', 14, 'DC01', win({ subjectUserName: '<b>x' })).text.includes('&lt;b&gt;x'),
};
let failed = 0;
for (const [name, ok] of Object.entries(tests)) {
  if (!ok) failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
}
console.log(`\n${Object.keys(tests).length - failed}/${Object.keys(tests).length} passed`);
process.exitCode = failed ? 1 : 0;
