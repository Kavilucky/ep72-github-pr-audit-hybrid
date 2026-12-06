// Прогон узлов Code из audit_n8n.json с подставными данными. Запуск: node validate_workflow.mjs
import { readFileSync } from 'node:fs';

const wf = JSON.parse(readFileSync(new URL('./audit_n8n.json', import.meta.url), 'utf8'));
const sql = readFileSync(new URL('./init.sql', import.meta.url), 'utf8');
const results = [];
const ok = (name, cond, extra = '') => { results.push(Boolean(cond)); console.log((cond ? 'PASS ' : 'FAIL ') + name + (cond ? '' : '  ' + JSON.stringify(extra))); };
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
const node = (name) => wf.nodes.find((n) => n.name === name);
const run = async (name, json) => new AsyncFunction('$json', node(name).parameters.jsCode)(json);

const names = wf.nodes.map((n) => n.name);
const triggers = ['GitHub Webhook', 'Telegram Trigger'];
ok('все связи ведут на существующие узлы', Object.entries(wf.connections).every(([from, c]) => names.includes(from) && c.main.flat().every((l) => names.includes(l.node))));
ok('все узлы, кроме триггеров, достижимы', names.filter((n) => !triggers.includes(n)).every((n) => Object.values(wf.connections).some((c) => c.main.flat().some((l) => l.node === n))));
ok('идентификаторы подключений пустые', wf.nodes.every((n) => Object.values(n.credentials || {}).every((c) => c.id === '' && c.name === '')));
ok('нет webhookId и instanceId', !JSON.stringify(wf).match(/webhookId|instanceId/));
ok('данные выполнений не сохраняются', wf.settings.saveDataSuccessExecution === 'none' && wf.settings.saveDataErrorExecution === 'none');
ok('ссылки $(...) указывают на существующие узлы', [...JSON.stringify(wf).matchAll(/\$\('([^']+)'\)/g)].every((m) => names.includes(m[1])));
ok('вебхук берет сырое тело для проверки подписи', node('GitHub Webhook').parameters.options.rawBody === true && node('Verify Signature').parameters.contentType === 'binaryData');
ok('подпись передается сервису', JSON.stringify(node('Verify Signature').parameters).includes('x-hub-signature-256'));
ok('в сценарии нет токена GitHub', !JSON.stringify(wf).includes('GITHUB_TOKEN'));
const queries = wf.nodes.filter((n) => n.type.endsWith('postgres'));
ok('число параметров SQL совпадает', queries.every((n) => {
  const used = new Set(n.parameters.query.match(/\$\d/g));
  const inner = n.parameters.options.queryReplacement.match(/\{\{\s*\[([\s\S]*)\]\s*\}\}/)[1];
  let depth = 0, count = 1;
  for (const ch of inner) { if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--; else if (ch === ',' && !depth) count++; }
  return used.size === count;
}));
ok('все функции из запросов есть в init.sql', queries.every((n) => sql.includes('CREATE FUNCTION ' + n.parameters.query.match(/SELECT (\w+)\(/)[1] + '(')));

const cb = (data, from = 7, type = 'private') => ({ callback_query: { id: 'q', data, from: { id: from }, message: { chat: { id: 7, type } } } });
let r = (await run('Route', cb('a:allow:12')))[0]?.json;
ok('кнопка разрешить', r.type === 'callback' && r.action === 'allow' && r.auditId === 12, r);
r = (await run('Route', cb('a:block:12')))[0]?.json;
ok('кнопка оставить блок', r.action === 'block', r);
ok('чужая кнопка игнорируется', (await run('Route', cb('a:allow:12', 8))).length === 0);
ok('мусор в кнопке игнорируется', (await run('Route', cb('a:drop:12'))).length === 0 && (await run('Route', cb('a:allow:x'))).length === 0);
ok('групповой чат игнорируется', (await run('Route', cb('a:allow:1', 7, 'group'))).length === 0);
r = (await run('Route', { message: { chat: { id: 7, type: 'private' }, text: '/start' } }))[0]?.json;
ok('/start отдает номер чата', r.type === 'start' && r.chatId === 7, r);
ok('обычный текст игнорируется', (await run('Route', { message: { chat: { id: 7, type: 'private' }, text: 'привет' } })).length === 0);
r = await run('Split Messages', { messages: [{ method: 'sendMessage', body: { chat_id: 1 } }, { method: 'sendMessage', body: { chat_id: 2 } }] });
ok('сообщения разложены по элементам', r.length === 2 && r[1].json.body.chat_id === 2, r);
ok('нет сообщений: ничего не отправляется', (await run('Split Messages', { messages: [] })).length === 0);

console.log('\n' + results.filter(Boolean).length + '/' + results.length);
process.exit(results.every(Boolean) ? 0 : 1);
