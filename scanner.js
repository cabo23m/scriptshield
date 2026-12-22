// One engine for the offline page and Node. Never evaluate project source.
'use strict';
const ScriptShield = (() => {
  const limit = 4 * 1024 * 1024;
  const rules = [
    ['SS01','high','Literal secret','Rotate exposed secrets. Read values from Script Properties on the server.',
      /["']?\b[\w$]{0,48}(?:api_?key|access_?token|password|passcode|secret|private_?key|refresh_?token|auth_?token|bearer_?token)\b["']?\s*[:=]\s*(?:["'`][^"'\r\n`]+["'`]|\d+\b)/gi],
    ['SS02','high','Private link or key','Remove the link or key and rotate it if shared.',
      /(?:[?&](?:key|token|access_token|signature|secret)=[^\s"'`&<>]+|\bAIza[\w-]{35}|\bgh[pousr]_[\w]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/gi],
    ['SS03','medium','Email address','Use a configurable recipient or fictional example.',
      /[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}\b/gi],
    ['SS04','medium','Google resource ID','Move deployment URLs, script IDs and document IDs to private configuration.',
      /(?:script\.google\.com\/(?:macros\/s|home\/projects)\/|docs\.google\.com\/\w+\/d\/|drive\.google\.com\/drive\/folders\/|openById\(\s*["']|["']scriptId["']\s*:\s*["'])[\w-]{8,}/gi],
    ['SS05','high','Embedded records','Remove real records and start with an empty collection.',
      /["']?\b(?:bank|transactions|guests|responses|contacts|payments|customers|employees|ledger|attendees)\b["']?\s*[:=]\s*\[\s*[^\s\]]/gi],
    ['SS06','medium','Inline media','Inspect or replace embedded images, video and audio before sharing.',
      /data:(?:image|audio|video)\/[a-z0-9.+-]+[;,]/gi],
    ['SS07','medium','Broad web app access','Check the access and execution identity. Start with MYSELF.',
      /["']access["']\s*:\s*["'](?:ANYONE(?:_ANONYMOUS)?|DOMAIN)["']/gi],
    ['SS08','medium','Location data','Replace map pins and coordinates with placeholders.',
      /(?:maps\.app\.goo\.gl\/[\w-]+|["']?\b(?:lat|lng|lon|longitude|latitude)\b["']?\s*[:=]\s*-?\d{1,3}\.\d{4,})/gi],
    ['SS09','medium','Opaque payload','Review encoded content separately. Only recognized gzip text is expanded.',
      /[A-Za-z0-9+/_-]{256,}={0,2}/g]
  ];
  async function inflate(encoded, budget) {
    const bytes = Uint8Array.from(atob(encoded.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
    const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
    const decoder = new TextDecoder('utf-8',{fatal:true});
    let result = '';
    while (true) {
      const {value,done} = await reader.read();
      if (done) return result + decoder.decode();
      budget.left -= value.length;
      if (budget.left < 0) { await reader.cancel(); throw Error('Expansion limit'); }
      result += decoder.decode(value,{stream:true});
    }
  }
  async function scan(text, json=false) {
    const findings = [], budget = {left:limit};
    let incomplete = false, expanded = 0, attempts = 0;
    function warn(source, issue) {
      incomplete = true;
      if (findings.length < 250) findings.push({id:'SS10',severity:'high',title:issue,source,line:1,fix:'Review manually. This scan is incomplete.'});
    }
    async function inspect(input, source) {
      if (findings.length >= 250) {incomplete = true; return;}
      for (const [id,severity,title,fix,re] of rules) {
        let offset=0, line=1;
        for (const match of input.matchAll(re)) {
          if (findings.length >= 250) {incomplete=true;return;}
          for (;offset<match.index;offset++) if (input[offset]==='\n') line++;
          findings.push({id,severity,title,fix,source,line});
        }
      }
      if (source.includes('/gzip')) {
        if (/H4sI/.test(input)) warn(source,'Nested compressed content');
        return;
      }
      // Join literal base64 chunks used by Apps Script asset arrays.
      const joined=input.replace(/["']\s*,\s*["'](?=[A-Za-z0-9+/_-]{16})/g,'');
      for (const m of joined.matchAll(/H4sI[A-Za-z0-9+/_=-]{4,}/g)) {
        if (++attempts>8) {warn(source,'Archive count exceeded');break;}
        let unpacked;
        try { unpacked=await inflate(m[0],budget); }
        catch { warn(source,'Unreadable or oversized gzip');continue; }
        expanded++;
        const label=source+'/gzip '+expanded;
        findings.push({id:'SS11',severity:'medium',title:'Compressed text',source:label,line:1,fix:'Review the expanded source before publishing.'});
        await inspect(unpacked,label);
      }
    }
    if (new TextEncoder().encode(text).length>limit) warn('input','File exceeds 4 MiB');
    else {
      let data;
      if (json || /^\s*\{/.test(text)) {
        try { data=JSON.parse(text); } catch { if(json) warn('input','Invalid JSON'); }
      }
      if (Array.isArray(data?.files)) {
        if (!data.files.length) warn('input','Empty export');
        if (data.files.length>200) warn('input','Export exceeds 200 files');
        const files=data.files;
        delete data.files;
        await inspect(JSON.stringify(data),'metadata');
        for (const [i,f] of files.slice(0,200).entries()) {
          if(typeof f?.source!=='string') {warn('input','Missing export source');await inspect(JSON.stringify(f),'metadata '+(i+1));continue;}
          const {source,...meta}=f;
          await inspect(JSON.stringify(meta),'metadata '+(i+1));
          await inspect(source,'file '+(i+1));
        }
      } else {
        await inspect(text,'input');
      }
    }
    return {incomplete,expanded,findings};
  }
  return {scan,limit};
})();
if (typeof module !== 'undefined') module.exports = ScriptShield;
