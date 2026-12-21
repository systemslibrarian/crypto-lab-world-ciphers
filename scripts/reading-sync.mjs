import { readFileSync, writeFileSync } from 'node:fs';

const records = JSON.parse(readFileSync(new URL('../src/reading.json', import.meta.url), 'utf8'));
const escape = (text) => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const citation = (record) => {
  const byline = [record.authors.join(', '), record.editors.length ? `${record.editors.join(', ')} (${record.editors.length === 1 ? 'ed.' : 'eds.'})` : ''].filter(Boolean).join('; ');
  return `${byline}. ${record.title}. ${record.identifier}, ${record.publisher}, ${record.year}.`;
};
const markdown = records.map((r) => `- **${r.label}.** ${citation(r)} [doi:${r.doi}](https://doi.org/${r.doi}). ${r.note}`).join('\n');
const items = records.map((r) => `      <li role="listitem"><strong>${escape(r.label)}.</strong> ${escape(citation(r))} <a href="https://doi.org/${escape(r.doi)}" target="_blank" rel="noopener noreferrer">doi:${escape(r.doi)}</a>. ${escape(r.note)}</li>`).join('\n');
const html = `<section id="further-reading" aria-labelledby="further-reading-title">
    <h2 id="further-reading-title">Further reading</h2>
    <p>These RFCs document the Camellia, ARIA, Kuznyechik and SEED panels.</p>
    <ul role="list">
${items}
    </ul>
  </section>`;
const start = '<!-- BEGIN GENERATED FURTHER READING -->';
const end = '<!-- END GENERATED FURTHER READING -->';
for (const [name, content] of [['README.md', markdown], ['index.html', html]]) {
  const file = new URL('../' + name, import.meta.url);
  const before = readFileSync(file, 'utf8');
  if (before.split(start).length !== 2 || before.split(end).length !== 2 || before.indexOf(start) >= before.indexOf(end)) throw new Error(`Invalid reading markers in ${name}`);
  const after = before.slice(0, before.indexOf(start)) + `${start}\n\n${content}\n\n${end}` + before.slice(before.indexOf(end) + end.length);
  if (process.argv[2] === 'write') writeFileSync(file, after);
  else if (before !== after) throw new Error(`Reading is stale in ${name}; run npm run reading:write`);
}
console.log('Page and README reading lists match the source data.');
