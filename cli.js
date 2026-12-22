#!/usr/bin/env node
'use strict';
const fs=require('node:fs/promises');
const path=require('node:path');
const {scan,limit}=require('./scanner');
const args=process.argv.slice(2);
const json=args.includes('--json');
const params=args.filter(x=>x!=='--json');
if(params[0]==='scan') params.shift();
const usage='Usage: node cli.js scan <file-or-directory> [--json]';
if(args.includes('--help')) {console.log(usage);process.exit(0);}
if(params.length!==1||params[0].startsWith('-')) {console.error(usage);process.exit(2);}
const report={files:0,skipped:0,incomplete:false,results:[]};
let bytes=0, hits=0, visited=0;
async function visit(file,root=false) {
  if (++visited>5000 || hits>=2000) throw Error();
  const stat=await fs.lstat(file);
  if (stat.isDirectory()) {
    for(const name of (await fs.readdir(file)).sort()) {
      if(['.git','node_modules'].includes(name)) continue;
      await visit(path.join(file,name));
    }
    return;
  }
  if (!stat.isFile()) {report.skipped++;report.incomplete=true;return;}
  if (!root&&!/\.(gs|[cm]?js|ts|html?|json|css|txt|env)$/i.test(file)) {report.skipped++;return;}
  if(stat.size>limit || (bytes+=stat.size)>32*limit || report.files>=500) throw Error();
  const text=new TextDecoder('utf8',{fatal:true}).decode(await fs.readFile(file));
  const result=await scan(text,/\.json$/i.test(file));
  report.files++;
  report.incomplete ||= result.incomplete;
  hits+=result.findings.length;
  // Only local human-readable output includes paths.
  if(!json && (result.findings.length||result.incomplete)) {
    console.log('File '+JSON.stringify(path.relative(process.cwd(),file)));
    for(const f of result.findings) console.log('  '+f.source+':'+f.line+' '+f.severity+' '+f.id+' '+f.title+' — '+f.fix);
  }
  report.results.push({index:report.files,...result});
}
(async()=>{
  try {await visit(params[0],true);} catch {report.incomplete=true;}
  if(!report.files) report.incomplete=true;
  report.status=report.incomplete?'incomplete':hits?'review':'no matches';
  console.log(json?JSON.stringify(report):report.files+' scanned, '+report.skipped+' skipped, '+hits+' findings — '+report.status);
  process.exitCode=report.incomplete?2:hits?1:0;
})();
