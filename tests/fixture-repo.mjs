/**
 * Writes a small synthetic repository for the tests. Every token is generated
 * here from a fixed seed: nothing is real, and this file holds no literal
 * secrets for the scanner to flag.
 *
 * tests/experiment-findings.json was recorded from exactly this repository, so
 * changing anything here means recording that file again.
 */
import fs from "node:fs";
import path from "node:path";

export function writeFixtureRepo(out) {
  let seed = 20261223;
  const rnd = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 2 ** 32; };
  const AN="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",UP="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",HX="0123456789abcdef";
  const g=(p,n,a=AN)=>p+Array.from({length:n},()=>a[Math.floor(rnd()*a.length)]).join("");
  const crcT=(()=>{const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
  const crc=x=>{let c=~0;for(const ch of Buffer.from(x))c=crcT[(c^ch)&255]^(c>>>8);return (~c)>>>0};
  const b62=(n,l)=>{const A="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";let r="";while(n){r=A[n%62]+r;n=Math.floor(n/62)}return r.padStart(l,"0")};
  const ghp=()=>{const b=g("",30);return "ghp_"+b+b62(crc(b),6)};
  const pem=()=>["-----BEGIN RSA PRIVATE "+"KEY-----",...Array.from({length:14},()=>g("",64,AN+"+/")),"-----END RSA PRIVATE "+"KEY-----"].join("\n");
  const jwt=()=>[JSON.stringify({alg:"HS256",typ:"JWT"}),JSON.stringify({sub:g("",8),iat:1790000000,name:"Ann"})].map(x=>Buffer.from(x).toString("base64url")).join(".")+"."+g("",43);
  const W=(f,t)=>{const p=path.join(out,f);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,t)};
  const aws=()=>g("AKIA",16,UP);
  W("src/config.js",`// app config\nexport const region = "eu-west-1";\nconst awsKey = "${aws()}";\nconst api_key = "${g("",40)}";\nconst greeting = "hello world";\nexport default { awsKey };\n`);
  W("src/multi.js",`const a = { key: "${aws()}", token: "${ghp()}" };\nconst b = "${aws()}"; const c = "${aws()}";\n`);
  W("src/long.js",`const api_secret = "${g("",600)}";\n`);
  W("src/fences.md","# Doc\n```js\nconst api_key = \""+g("",36)+"\";\n```\nInline `x`\n");
  W("src/url.py",`DB = "postgres://admin:${g("",22)}@db.prod.internal:5432/app"\npassword = "${g("",18)}"\n`);
  W("src/concat.js",`const t = "ghp_" + "${ghp().slice(4,20)}" +\n  "${g("",20)}";\nconst k = "AKIA" + "${g("",16,UP)}";\n`);
  W("src/jwt.ts",`const auth = "Bearer ${jwt()}";\n`);
  W("keys/deploy.pem",pem()+"\n");
  W("src/embedded.py",`KEY = """${pem()}"""\nprint("ok")\n`);
  W("bom.env","\uFEFFSTRIPE_SECRET_KEY="+g("sk_live_",40)+"\r\nDEBUG=true\r\nAPI_TOKEN="+g("",32)+"\r\n");
  W("emoji.js",`// 🚀🚀 launch\nconst api_key = "${g("",40)}"; // 🎉\n`);
  W("dist/bundle.js",`var k="${aws()}";var t="${ghp()}";\n`);
  W("build/env.json",JSON.stringify({client_secret:g("",40),name:"x"},null,2));
  W("vendor/lib/cfg.php",`<?php $secret_key = "${g("",40)}"; $aws="${aws()}";\n`);
  W("inference/serve.py",`API_KEY = "${g("",44)}"\nAWS = "${aws()}"\n`);
  W("coverage/x.txt",`token: ${ghp()}\n`);
  W("public/app.min.js",`!function(){var a="${aws()}"}();`);
  W("public/app.js.map",JSON.stringify({version:3,sourcesContent:[`const k="${aws()}"`]}));
  W("package-lock.json",JSON.stringify({name:"x",packages:{"a":{resolved:`https://user:${g("",24)}@npm.example.net/a.tgz`,integrity:"sha512-"+g("",86)+"=="}}},null,2));
  W("tests/fixtures/creds.json",JSON.stringify({aws:aws(),api_key:g("",40)},null,1));
  W("docs/readme.md",`Use \`AKIAIOSFODNN7EXAMPLE\` as an example. your_api_key_here\nuuid 3f2b8c1e-4a5d-4e6f-8a9b-1c2d3e4f5a6b\nsha256: ${g("",64,HX)}\n`);
  W("src/clean.js","export const answer = 42;\n");
  W("big/data.sql","-- "+"x".repeat(1_400_000)+`\nINSERT INTO t VALUES ('${aws()}');\n`);
  W("big/huge.txt","y".repeat(2_300_000)+`\nkey = "${aws()}"\n`);
  W("bin/late-nul.dat",Buffer.concat([Buffer.from(`api_key="${g("",40)}"\n`.padEnd(3000,"z")),Buffer.from([0]),Buffer.from("tail")]));
  W("dup.txt",Array.from({length:6},()=>`api_key = "${g("",40)}"`).join("\n")+"\n");
  {const k=g("",40);W("dup-line.js",`const api_key="${k}", other_api_key="${k}";\n`)}
  W("spaces dir/a b.yml",`secret: ${g("",40)}\ntoken: ${g("glpat-",20)}\nslack: ${g("xoxb-",12,"0123456789")}-${g("",12,"0123456789")}-${g("",24)}\n`);
  W(".github/workflows/ci.yml",`env:\n  NPM_TOKEN: ${g("npm_",36)}\n  AWS: ${aws()}\n`);
  W("weak/borderline.js",Array.from({length:60},(_,i)=>`const ${["token","auth","session","ref","handle","code"][i%6]}${i} = "${g("",16+i%20,[AN,HX,AN+"-_",UP][i%4])}";`).join("\n")+"\n");
}
