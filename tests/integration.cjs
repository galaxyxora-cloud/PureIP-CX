// No changes to the real controller, system proxy, TUN or subscriptions.
// Child processes route only to disposable listeners on this PC.
const fs=require('fs'),cp=require('child_process'),path=require('path'),vm=require('vm'),net=require('net'),http=require('http'),assert=require('assert/strict');
process.chdir(path.resolve(__dirname,'..'));
const run=path.resolve('build','lab-'+require('crypto').randomBytes(6).toString('hex'));
fs.mkdirSync(run);fs.writeFileSync(path.join(run,'.isolated'),'1');
const fakeScript="function main(config, profileName) { config.preserved = profileName; return config; }\r\n";
const corePath=process.argv[2];
assert(corePath && fs.existsSync(corePath),'Pass the full path to verge-mihomo.exe');
const datadir=process.argv[3]||path.join(process.env.APPDATA,'io.github.clash-verge-rev.clash-verge-rev');
const socketPath='\\\\.\\pipe\\verge-mihomo-production-'+require('crypto').randomBytes(24).toString('hex');
const ctl=path.join(run,'clash-verge.yaml'),js=path.join(run,'profiles','isolated.js');
let core,logs='',listeners=[],receipts=[];
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function listen(s){listeners.push(s);return new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)))}
function proxy(tag){
 return listen(net.createServer(s=>{s.on('error',()=>{});let ready=false;s.on('data',d=>{
  if(!ready){
   const loop=d.toString().match(/^CONNECT 127\.0\.0\.1:(\d+) HTTP\/1\.1/);
   if(loop&&tag==='loopback'){
    s.removeAllListeners('data');
    const back=net.createConnection({host:'127.0.0.1',port:+loop[1]},()=>{s.write('HTTP/1.1 200 Connection established\r\n\r\n');s.pipe(back).pipe(s)});
    back.on('error',()=>s.destroy());s.on('close',()=>back.destroy());return;
   }
   if(!d.toString().startsWith('CONNECT '))return s.destroy();ready=true;s.write('HTTP/1.1 200 Connection established\r\n\r\n');
  }
  else{receipts.push(tag);if(d.toString().startsWith("keep"))s.write("ready\r\n");else if(d.toString().startsWith("GET "))s.end("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "+tag.length+"\r\n\r\n"+tag);else s.end(tag+'\r\n')}
 })}))
}
const get=(p)=>new Promise((ok,no)=>http.get({socketPath,path:p,timeout:2600},r=>{let buf='';r.on('data',d=>buf+=d);r.on('end',()=>ok(JSON.parse(buf)))}).on('error',no).on('timeout',function(){this.destroy()}));
function selectInLab(name){
 return new Promise((resolve,reject)=>{
  const req=http.request({socketPath,path:'/proxies/'+encodeURIComponent('策略 A'),method:'PUT',headers:{'Content-Type':'application/json'},timeout:2500},res=>{
   res.resume();res.once('end',()=>res.statusCode===204?resolve():reject(Error('lab switch '+res.statusCode)));
  });
  req.on('error',reject);req.on('timeout',()=>req.destroy());req.end(JSON.stringify({name}));
 });
}
function command(file,args){
 return new Promise((ok,no)=>cp.execFile(file,args,{timeout:35000,windowsHide:true},(err,out,stderr)=>{
 if(err)return no(Error(path.basename(file)+' '+args.slice(1).join(' ')+' '+out+' '+stderr));
 console.log(out.trim());ok(out);
 }))
}
async function main(){
 const a=await proxy('alpha'),b=await proxy('beta'),local=await proxy('loopback'),base=await proxy('original');
 const socks=await listen(net.createServer(s=>{
  let state=0;s.on('error',()=>{});s.on('data',buf=>{
   if(state===0){if(buf[0]!==5)return s.destroy();s.write(Buffer.from([5,0]));state++}
   else if(state===1){assert.equal(buf[0],5);assert.equal(buf[1],1);s.write(Buffer.from([5,0,0,1,127,0,0,1,70,13]));state++}
   else{s.end("socks-ok\r\n")}
  })
 }));
 const echo=await listen(net.createServer(s=>{s.on('error',()=>{});s.once('data',()=>s.end('LAN\r\n'))}));
 const hold=net.createServer(),port=await listen(hold);hold.close();assert.notEqual(port,7897);
 fs.mkdirSync(path.dirname(js));fs.writeFileSync(js,fakeScript);
 fs.writeFileSync(path.join(run,'profiles.yaml'),"current: LabFixture\nitems:\n- uid: LabFixture\n  name: test\n  option:\n    script: isolated\n- uid: isolated\n  type: script\n  file: isolated.js\n");
 const client=path.resolve('build','Client.exe');
 const app='App (x86)\\Demo.exe',helper='App (x86)\\resources\\child.exe',other='Other\\Other.exe',foreign='Unmanaged\\child.exe';
 const external='Tools\\worker.exe',duplicate='Unmanaged\\worker.exe';
 for(const exe of [app,helper,other,foreign,external,duplicate]){let dest=path.join(run,exe);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.copyFileSync(client,dest)}
 for(const data of ['Country.mmdb','geosite.dat','geoip.dat'])fs.copyFileSync(path.join(datadir,data),path.join(run,data));
 const rows=[['alpha',a],['beta',b],['original',base]].map(([name,p])=>({type:'http',name,server:'127.0.0.1',port:p}));
 const groups=[{name:'策略 A',type:'select',proxies:['alpha','beta']},{name:'策略 B',type:'select',proxies:['beta']}];
 const raw=['mode: rule','mixed-port: '+port,'find-process-mode: strict','allow-lan: false','log-level: warning','external-controller-pipe: '+socketPath,'profile:','  store-selected: false','tun:','  enable: false','dns:','  enable: true','  nameserver:','  - 127.0.0.1:1','proxies:',...rows.map(x=>'- '+JSON.stringify(x)),'proxy-groups:',...groups.map(x=>'- '+JSON.stringify(x)),'rules:','- MATCH,original',''].join('\n');
 fs.writeFileSync(ctl,raw);
 core=cp.spawn(corePath,['-d',run,'-f',ctl],{windowsHide:true});
 for(const s of [core.stdout,core.stderr])s.on('data',data=>logs+=data);
 for(let i=0;i<50;i++){
  if(core.exitCode!=null)throw Error('core exited');
  try{await get('/version');break}catch{await wait(110)}
 }
 let cfg=await get('/configs');assert(!cfg.tun.enable);assert.equal(cfg['mixed-port'],port);
 const task=mode=>command(path.resolve('build','suite.exe'),[run,mode,String(local),String(socks)]);
 const test=(f,want,url='any.invalid:443')=>command(path.join(run,f),[String(port),url,want]);
 const guard=setTimeout(()=>{core.kill();throw Error('held connection test timed out')},100000);guard.unref();
 const keep=net.createConnection({host:'127.0.0.1',port},()=>keep.write("CONNECT keep.invalid:443 HTTP/1.1\r\nHost: keep.invalid:443\r\n\r\n"));
 keep.on("error",()=>{});await new Promise(r=>keep.once("data",r));
 keep.write('keep\r\n');await new Promise(r=>keep.once("data",r));
 const kept=(await get('/connections')).connections.find(c=>+c.metadata.sourcePort===keep.localPort).id;
 await test(foreign,'original');await task('first');
 const testJS=()=>{
  const context=vm.createContext({cfg:{rules:['MATCH,original'],proxies:rows,'proxy-groups':groups,dns:{enable:true}}});
  const line=fs.readFileSync(js,'utf8');
  let out=vm.runInContext(line+"\nmain(cfg,'fixture')",context,{timeout:1500});
  assert.equal(out.preserved,'fixture');assert.equal(out.rules.at(-1),'MATCH,original');
  assert.equal(out.dns['nameserver-policy']['+.test.invalid'],'https://1.1.1.1/dns-query#策略 B');
  let fail=vm.runInNewContext(line+"\nmain({rules:[]},'fixture')",{},{timeout:1500});
  assert(fail.rules[0].endsWith(',REJECT'));
  assert.equal(fail.dns['nameserver-policy']['+.test.invalid'],'https://1.1.1.1/dns-query#REJECT');
  return out;
 };
 testJS();await test(app,'alpha');await test(helper,'alpha');await test(other,'beta');await test(foreign,'original');
 await test(helper,'beta','a.test.invalid:443');await test(app,'LAN','127.0.0.1:'+echo);
 await task('conflict');await task('terminal');
 const terminal=testJS().listeners[0],tport=terminal.port;
 assert.equal(terminal.name,'PureIP-CLI-dedicated');assert.equal(terminal.listen,'127.0.0.1');
 assert.throws(()=>vm.runInNewContext(fs.readFileSync(js,'utf8')+"\nmain(cfg,'lab')",{cfg:{listeners:[{name:'custom',port:tport}]}}),/conflict/);
 const cli=(want,url='terminal.invalid:443')=>command(path.join(run,other),[String(tport),url,want]);
 await test(other,'alpha');await cli('beta');await cli('LAN','127.0.0.1:'+echo);
 const dedicated=net.createConnection({host:'127.0.0.1',port:tport},()=>dedicated.write("CONNECT scoped.invalid:443 HTTP/1.1\r\nHost: scoped.invalid:443\r\n\r\n"));
 dedicated.on("error",()=>{});await new Promise(r=>dedicated.once("data",r));
 dedicated.write('keep\r\n');await new Promise(r=>dedicated.once("data",r));
 const scoped=(await get('/connections')).connections.find(c=>+c.metadata.sourcePort===dedicated.localPort);
 assert.equal(scoped.metadata.inboundName,terminal.name);assert.equal(scoped.chains[0],'beta');dedicated.destroy();
 console.log('PASS actual connection metadata confirms terminal name and chain');
 await task('terminal-sites');await test(app,'alpha','sub.app.invalid:443');await test(app,'beta','one.app.invalid:443');
 await test(other,'beta','sub.app.invalid:443');await test(foreign,'original','one.app.invalid:443');
 await cli('alpha','sub.app.invalid:443');await cli('beta','one.app.invalid:443');await cli('beta','test.invalid:443');
 await cli('LAN','127.0.0.1:'+echo);await task('command');
 assert.equal(testJS().listeners[0].port,tport);
 await task('terminal-fallback');await cli('beta','unmatched.invalid:443');
 await test(app,'beta','unmatched.invalid:443');await test(app,'alpha','sub.app.invalid:443');
 console.log('PASS per-app sites and command inbound with precedence over command EXE');
 await task('fixed');
 await assert.rejects(new Promise((resolve,reject)=>{
  const c=net.createConnection({port:tport,host:'127.0.0.1'},()=>{c.end();resolve()});c.on('error',reject)
 }),{code:'ECONNREFUSED'});
 console.log('PASS old terminal listener closed');
 const inUse=testJS();
 assert(inUse.rules.some(s=>s.includes('_extra>')&&s.endsWith(',beta')));
 const wrapped=fs.readFileSync(js,'utf8');
 for(const cfg of [
  {proxies:rows.filter(n=>n.name!=='beta'),'proxy-groups':groups.concat({name:'beta',type:'select',proxies:['alpha']})},
  {proxies:rows.filter(n=>n.name!=='beta'),'proxy-groups':groups},
  {proxies:rows.filter(n=>n.name!=='beta').concat({name:'beta',type:'direct'}),'proxy-groups':groups}
 ]){
  const guarded=vm.runInNewContext(wrapped+"\nmain(cfg,'lab')",{cfg},{timeout:1500});
  assert(!guarded.rules.some(x=>x.endsWith(',beta')),'invalid pin must reject');
  assert(guarded.rules.some(x=>x.includes('_extra>')&&x.endsWith(',REJECT')));
 }
 console.log('PASS missing, group or direct replacement rejected on subscription refresh');
 const marker=path.join(run,'process-tree');
 const tree=async flag=>{
  const offset=receipts.length;
  await command(path.join(run,app),['tree',String(port),'tree.invalid:443','beta',flag,path.join(run,helper),path.join(run,external)]);
  assert.deepEqual(receipts.slice(offset),['beta','beta','beta'],'all three outbound handshakes must reach beta');
 };
 const checkTree=tree(marker);checkTree.catch(()=>{});
 try{
  for(let i=0;i<120&&!fs.existsSync(marker+'.ready');i++)await wait(70);
  assert(fs.existsSync(marker+'.ready'),'tree ready');await task('inspect');
 }finally{fs.writeFileSync(marker+'.done','1');await checkTree;}
 await test(other,'alpha');await test(foreign,'original');await test(duplicate,'original');
 await selectInLab('beta');await test(other,'beta');await tree('-');
 await selectInLab('alpha');await test(other,'alpha');await tree('-');await test(duplicate,'original');
 console.log('PASS fixed outbound for real parent, child and grandchild during two isolated selector switches');
 await task('override');await test(app,'beta');await test(helper,'alpha');await test(external,'original');
 await task('local');assert(testJS().proxies[0].name.startsWith('PureIP-VPN-'));
 await test(helper,'loopback');await test(other,'beta');await test(foreign,'original');
 await task('socks');await test(app,'socks-ok');await test(helper,'socks-ok');await test(foreign,'original');
 await task('rollback');await task('locked');await test(helper,'socks-ok');await task('smart');await task('list');await test(app,'alpha');await test(foreign,'LAN','127.0.0.1:'+echo);
 await task('original');assert.equal(fs.readFileSync(js,'utf8'),fakeScript);assert.equal(fs.readFileSync(ctl,'utf8'),raw);
 await test(app,'original');await test(other,'original');await test(foreign,'original');
 assert((await get('/connections')).connections.some(c=>c.id===kept),'unrelated held connection lost');keep.destroy();console.log('PASS unrelated connection ID survived all reloads');
 console.log('PASS process + helper, second app, foreign app, LAN, domain, local proxy, smart, whitelist, original JS/YAML, history');
}
main().catch(e=>{console.error(e,logs.slice(-1600));process.exitCode=1}).finally(async()=>{
 if(core&&core.exitCode===null){core.kill();await Promise.race([new Promise(r=>core.once('exit',r)),wait(1200)])}
 for(const s of listeners)s.close();
 const abs=fs.realpathSync(run);
 if(path.dirname(abs)===fs.realpathSync('build')&&/^lab-[a-f0-9]{12}$/.test(path.basename(abs))&&fs.existsSync(path.join(abs,'.isolated'))){
  for(const file of ['Country.mmdb','geosite.dat','geoip.dat']){let f=path.join(abs,file);if(fs.existsSync(f))fs.unlinkSync(f)}
 }
});
