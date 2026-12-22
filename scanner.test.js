const test=require('node:test');
const assert=require('node:assert/strict');
const {scan,limit}=require('./scanner');
const {gzipSync}=require('node:zlib');
const {spawnSync}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const {randomUUID}=require('node:crypto');
const demo=`demo${randomUUID()}@example.invalid`;
for(const [id,value] of Object.entries({
 SS01:`const DEFAULT_HOST_PASSCODE = "${randomUUID()}";`,
 SS02:`?key=${randomUUID()}`,
 SS03:demo,
 SS04:'SpreadsheetApp.openById("synthetic-id")',
 SS05:'const bank = [{amount:3}]',
 SS06:'data:image/jpeg;base64,AAAA',
 SS07:'{"access":"ANYONE_ANONYMOUS"}',
 SS08:'latitude: 12.345678',
 SS09:'a'.repeat(300)
}))test(id+' finds the line without echoing input',async()=>{
 const r=await scan('\n'+value);
 assert.ok(r.findings.some(f=>f.id===id&&f.line===2));
 assert.ok(!JSON.stringify(r).includes(value));
});
test('empty ledger and property reference',async()=>{
 assert.deepEqual((await scan('const bank=[];const apiKey=props.getProperty("KEY")')).findings,[]);
});
test('export preserves virtual locations without names',async()=>{
 const r=await scan(JSON.stringify({files:[{name:'hidden',source:'\n'+demo}]}));
 assert.equal(r.findings[0].source,'file 1');assert.equal(r.findings[0].line,2);
 assert.ok(!JSON.stringify(r).includes('hidden'));
});
test('gzip split across literals',async()=>{
 const s=gzipSync(demo).toString('base64url');
 const r=await scan(JSON.stringify([s.slice(0,16),s.slice(16)]));
 assert.equal(r.expanded,1);assert.ok(r.findings.some(f=>f.id==='SS03'));
});
test('limits and malformed files report incomplete',async()=>{
 for(const s of ['{','H4sIinvalid','x'.repeat(limit+1),gzipSync(' '.repeat(limit+1)).toString('base64')]){
  assert.ok((await scan(s,s==='{')).incomplete);
 }
});
test('CLI exit codes and JSON privacy',t=>{
 const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'shield-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const run=()=>spawnSync(process.execPath,['cli.js','scan',dir,'--json'],{encoding:'utf8'});
 assert.equal(run().status,2);
 const file=path.join(dir,'private.gs');
 fs.writeFileSync(file,'function hello(){}');assert.equal(run().status,0);
 fs.writeFileSync(file,demo);const r=run();assert.equal(r.status,1);
 assert.ok(!r.stdout.includes('private.gs')&&!r.stdout.includes(demo));
 assert.equal(JSON.parse(r.stdout).files,1);
 fs.writeFileSync(file,Buffer.from([255]));assert.equal(run().status,2);
});
test('empty or malformed export cannot silently pass',async()=>{
 for(const files of [[],[null],[{name:'No source'}]]) {
   assert.ok((await scan(JSON.stringify({files}),true)).incomplete);
 }
});
test('gzip marker alone in documentation is ignored',async()=>{
 assert.equal((await scan('Prefix: H4sI')).incomplete,false);
});
