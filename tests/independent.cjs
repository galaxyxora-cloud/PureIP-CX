// End-to-end Windows process tests. Every upstream is a loopback fixture.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const cp=require('node:child_process'),net=require('node:net'),https=require('node:https'),http=require('node:http');
const exe=path.resolve('build/routecheck.exe'),child=['child','hold-open'].includes(process.argv[2]);
const temp=child?process.env.CX_ROUTE_FIXTURE:fs.mkdtempSync(path.resolve('build/route-test-'));
const file=name=>path.join(temp,name),servers=[],events=[],violations=[];
let mode='',resolver=0,secure=0,changed=false;
function call(program,args,ok=0){
 return new Promise((resolve,reject)=>{
  cp.execFile(program,args,{timeout:38000,windowsHide:true,env:{...process.env,CX_ROUTE_FIXTURE:temp}},(err,out,stderr)=>{
   if((err?.code??0)!==ok)return reject(Error('Unexpected exit '+err?.code+' for '+args.join(' ')+'\n'+out+'\n'+stderr));
   resolve(out.trim());
  });
 });
}
function serve(srv){
 servers.push(srv);
 return new Promise((res,rej)=>{srv.once('error',rej);srv.listen(0,'127.0.0.1',()=>res(srv.address().port))});
}
function forward(s,port,ok){
 const remote=net.createConnection({host:'127.0.0.1',port},()=>{s.write(ok);s.pipe(remote).pipe(s)});
 s.on('close',()=>remote.destroy());remote.on('error',()=>s.destroy());
}
function target(s,proto,host,port,ok){
 if(host==='127.0.0.1'&&proto==='http')return forward(s,port,ok);
 events.push([proto,host,port]);
 if(host==='1.1.1.1'&&port===443)return forward(s,resolver,ok);
 if(host==='203.0.113.15'&&port===443)return forward(s,secure,ok);
 if(host!=='203.0.113.15'||port!==80){violations.push([proto,host,port]);s.destroy();return}
 s.write(ok);
 let raw='';
 s.on('data',b=>{
  raw+=b.toString();if(!raw.includes('\r\n\r\n'))return;
  if(!/^(GET|POST) \//.test(raw)||!/\r\nHost: [\w.-]+\.invalid\r\n/i.test(raw)||/Proxy-Authorization:/i.test(raw))violations.push(raw.slice(0,90));
  if(/^POST /.test(raw)&&!raw.endsWith('abcdef')&&!raw.endsWith('\r\n0\r\n\r\n'))return;
  s.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: '+proto.length+'\r\n\r\n'+proto);
 });
}
function proxy(proto){
 return net.createServer(s=>{
  s.on('error',()=>{});s.setTimeout(12000,()=>s.destroy());
  s.once('data',b=>{
   if(proto==='http'){
    const m=b.toString().match(/^CONNECT ([^: ]+):(\d+) HTTP\/1\.1\r\n/);
    if(!m){violations.push('no CONNECT');return s.destroy()}
    return target(s,proto,m[1],Number(m[2]),'HTTP/1.1 200 Connection established\r\n\r\n');
   }
   assert.deepEqual([...b],[5,1,0]);s.write(Buffer.from([5,0]));
   s.once('data',d=>{
    if(d.length!==10||d[3]!==1){violations.push('SOCKS5 requires IPv4 literal');return s.destroy()}
    target(s,proto,[...d.subarray(4,8)].join('.'),d.readUInt16BE(8),Buffer.from([5,0,0,1,127,0,0,1,1,1]));
   });
  });
 });
}
function dns(req,res){
 assert.equal(req.headers.host,'cloudflare-dns.com');
 assert.equal(req.socket.servername,'cloudflare-dns.com');
 const url=new URL(req.url,'https://cloudflare-dns.com');
 if(url.pathname==='/cdn-cgi/trace'){
  events.push(['trace']);req.socket.proved=1;
  if(mode==='redirect'){res.writeHead(302,{Location:'https://not-followed.invalid'});return res.end()}
  res.writeHead(200,{'Content-Type':'text/plain; charset=UTF-8'});
  res.write('ip='+(mode==='private'?'10.1.2.3':changed?'203.0.113.6':'203.0.113.4')+'\n');return res.end('loc=SG\n');
 }
 const name=url.searchParams.get('name');
 assert.equal(url.pathname,'/dns-query');assert.equal(req.headers.accept,'application/dns-json');
 assert.equal(url.searchParams.get('type'),'A');
 const control=name==='one.one.one.one';
 if(!req.socket.proved||!control&&req.socket.proved!==2)violations.push('premature '+name);
 if(control)req.socket.proved=2;
 events.push(['dns',name]);
 const data=control?(mode==='wrongControl'?'9.9.9.9':'1.1.1.1'):mode==='privateData'?'127.0.0.1':'203.0.113.15';
 const result={Status:0,TC:false,Question:[{name:name+'.',type:1}],Answer:[{name,type:1,data}]};
 if(!control&&mode==='mismatch')result.Question[0].name='else.invalid';
 if(!control&&mode==='change')changed=true; // leave existing TLS alive
 res.setHeader('Content-Type','application/dns-json');res.end(JSON.stringify(result));
}
const select=['--local-app','示例工具'],run=['--run',...select,'--'];
const curl=['--disable','--silent','--show-error','--max-time','12','--fail'];
async function routerTest(zip){
 const running=call(exe,['router',zip]);running.catch(()=>{});
 for(let i=0;i<300&&!fs.existsSync(file('router.txt'));i++)await new Promise(r=>setTimeout(r,45));
 if(!fs.existsSync(file('router.txt'))){await running;assert.fail('no loopback router')}
 const port=+fs.readFileSync(file('router.txt'),'utf8');
 assert(port>0&&port<=65535);
 const proxy='http://127.0.0.1:'+port;
 const curlExe=path.join(process.env.WINDIR,'System32','curl.exe');
 try{
  for(const [domain,expected] of [['demo.invalid','http'],['work.invalid','socks5'],['docs.work.invalid','http'],['a.work.invalid','socks5']]){
   const out=await call(curlExe,[...curl,'--noproxy','','--proxy',proxy,'http://'+domain+'/']);
   assert.equal(out,expected);
  }
  const before=events.length;
  await assert.rejects(call(curlExe,[...curl,'--noproxy','','--proxy',proxy,'http://blocked.invalid/']));
  await new Promise((resolve,reject)=>{
   const r=http.get({host:'127.0.0.1',port,path:'http://work.invalid/',headers:{Host:'work.invalid'}},res=>{
    res.resume();if(res.statusCode>=400)resolve();else reject(Error('unrelated process was not blocked'));
   });r.on('error',resolve);
  });
  assert.equal(events.length,before);
  console.log('PASS verified router import + TUN check, actual kernel on loopback only, process paths, domain routes, reject, job cleanup');
 }finally{fs.writeFileSync(file('quit'),'');await running}
}
async function worker(){
 const endpoint=process.env.HTTPS_PROXY;
 assert.match(endpoint,/^http:\/\/127\.0\.0\.1:\d+$/);
 assert.equal(process.env.HTTP_PROXY,endpoint);assert.equal(process.env.ALL_PROXY,endpoint);
 assert.equal(process.env.NODE_USE_ENV_PROXY,'1');
 fs.writeFileSync(file('ready.txt'),endpoint);
 for(let i=0;i<200&&!fs.existsSync(file('continue'));i++)await new Promise(r=>setTimeout(r,30));
 assert(fs.existsSync(file('continue')));
 for(const [domain,expected,options] of [
  ['demo.invalid','http',[]],['work.invalid','socks5',[]],['a.work.invalid','socks5',['--data','abcdef']],
  ['docs.work.invalid','http',['--data','abcdef','--header','Transfer-Encoding: chunked']],
  ['deep.docs.work.invalid','socks5',[]],['notwork.invalid','http',[]]
 ])assert.equal(await call('curl.exe',[...curl,...options,'http://'+domain+'/sample']),expected);
 // TLS is terminated by the destination fixture. Only this synthetic curl uses -k.
 assert.equal(await call('curl.exe',[...curl,'-k','https://private.work.invalid/secure']),'opaque');
 assert.equal(await call('curl.exe',[...curl,'http://blocked.invalid/'],22),'');
 assert.equal(await call('curl.exe',[...curl,'http://x.blocked.invalid/'],22),'');
 assert.equal(await call('curl.exe',[...curl,'http://demo.invalid:53/'],22),'');
 console.log('child-ok');
}
async function holdOpen(){
 const port=Number(new URL(process.env.HTTP_PROXY).port);
 const socket=net.connect({host:'127.0.0.1',port});
 const closed=new Promise((resolve,reject)=>{
  socket.once('close',resolve);socket.on('error',err=>{if(err.code!=='ECONNRESET')reject(err)});
  socket.setTimeout(9500,()=>reject(Error('existing tunnel left open')));
 });
 socket.write('CONNECT first.invalid:443 HTTP/1.1\r\nHost: first.invalid:443\r\n\r\n');
 await new Promise((resolve,reject)=>{
  socket.once('data',data=>data.toString().startsWith('HTTP/1.1 200')?resolve():reject(Error('initial CONNECT failed')));
  socket.once('error',reject);
 });
 await call('curl.exe',[...curl,'http://later.invalid/'],22);
 await closed;
 await assert.rejects(call('curl.exe',[...curl,'http://again.invalid/']));
 console.log('tunnels-closed');
}
async function main(){
 const h=await serve(proxy('http')),s=await serve(proxy('socks5'));
 fs.copyFileSync(exe,file('Demo.exe'),fs.constants.COPYFILE_EXCL);
 await call(exe,['init',String(h),String(s)]);
 const opts={pfx:fs.readFileSync(file('server.pfx')),passphrase:'fixture',minVersion:'TLSv1.2'};
 resolver=await serve(https.createServer(opts,dns));
 secure=await serve(https.createServer(opts,(req,res)=>{assert.equal(req.headers.host,'private.work.invalid');res.end('opaque')}));
 const book=file('CX-Data/local-apps.json'),initial=fs.readFileSync(book,'utf8');
 assert((await call(exe,['--list-apps'])).includes('示例工具'));
 await call(exe,['--check-app',...select,'--saved-hash','0'.repeat(64)],1);assert.equal(events.length,0);
 const out=await call(exe,['--check-app',...select]);
 assert.equal(out.split('203.0.113.4').length,3);assert.equal(events.length,6);
 assert.deepEqual(events.filter(x=>x[0]==='dns').map(x=>x[1]),['one.one.one.one','one.one.one.one']);
 const demo=await call(exe,['--launch',...select]);
 assert.equal(fs.readFileSync(file('launched.txt'),'utf8'),'http');
 console.log('PASS saved app EXE launched after verified TLS trace and control query on both VPNs');
 for(const [option,provider,expected] of [['--vpn','socks5','socks5'],['--proxy','http://127.0.0.1:'+h,'http']]){
  assert.equal(await call(exe,['--run',option,provider,'--','curl.exe',...curl,'http://demo.invalid/']),expected);
 }
 await call(exe,['--launch','--vpn','socks5','--',file('Demo.exe')]);
 assert.equal(fs.readFileSync(file('launched.txt'),'utf8'),'socks5');
 console.log('PASS protected one-off proxy, favorite CLI and one-off application');
 const beforeShell=events.length;await call(exe,['powershell']);
 assert.deepEqual(events.slice(beforeShell).filter(e=>e[1]==='203.0.113.15').map(e=>e[0]),['http','socks5']);
 console.log('PASS Windows PowerShell session-only Invoke-WebRequest and Invoke-RestMethod over per-app routes');
 if(process.env.CX_ROUTE_CORE){
  await call(exe,['isolated',process.env.CX_ROUTE_CORE]);
  console.log('PASS isolated Mihomo honors verified bootstrap, numeric CONNECT, real outbound chain confirmation and encrypted resolution');
 }
 if(process.argv[2])await routerTest(path.resolve(process.argv[2]));
 const command=call(exe,[...run,process.execPath,__filename,'child']);command.catch(()=>{});
 for(let i=0;i<400&&!fs.existsSync(file('ready.txt'));i++)await new Promise(r=>setTimeout(r,30));
 if(!fs.existsSync(file('ready.txt')))return await command;
 const port=+new URL(fs.readFileSync(file('ready.txt'),'utf8')).port;
 const before=events.length;
 const status=await new Promise((resolve,reject)=>{
  let r=http.get({host:'127.0.0.1',port,path:'http://other.invalid/',headers:{Host:'other.invalid'}},res=>{res.resume();resolve(res.statusCode)});
  r.on('error',reject);
 });
 assert.equal(status,403);assert.equal(events.length,before);
 fs.writeFileSync(file('continue'),'');
 assert.equal(await command,'child-ok');
 assert(!events.some(x=>x[0]==='dns'&&x[1].includes('blocked.invalid')));
 console.log('PASS unrelated PID denied, child curl over HTTP and SOCKS5, suffix, exact, reject, chunked POST, TLS tunnel');
 for(mode of ['redirect','private','wrongControl']){
  events.length=0;
  await call(exe,[...run,process.execPath,'-e','require("node:fs").writeFileSync(process.argv[1],"BAD")',file('premature')],1);
  assert(!fs.existsSync(file('premature')));assert(!events.some(x=>x[0]==='dns'&&x[1]!=='one.one.one.one'));
 }
 for(mode of ['mismatch','privateData']){
  events.length=0;await call(exe,[...run,'curl.exe',...curl,'http://rejected.invalid/'],22);
  assert(!events.some(x=>x[1]==='203.0.113.15'));
 }
 mode='change';events.length=0;
 await call(exe,[...run,'curl.exe',...curl,'http://first.invalid/','http://later.invalid/'],22);
 assert(events.some(x=>x[1]==='first.invalid')&&!events.some(x=>x[1]==='later.invalid'));
 assert.equal(events.filter(x=>x[1]==='203.0.113.15').length,1);
 changed=false;events.length=0;
 assert.equal(await call(exe,[...run,process.execPath,__filename,'hold-open']),'tunnels-closed');
 assert(!events.some(x=>['later.invalid','again.invalid'].includes(x[1])));
 console.log('PASS IP change terminates existing tunnel and prevents further lookups in same session');
 assert.equal(fs.readFileSync(book,'utf8'),initial);assert.deepEqual(violations,[]);
 const stored=JSON.parse(initial),app=stored.Apps[0],v=app.Route;
 const key=require('node:crypto').createHash('sha256').update('http|127.0.0.1:'+h+'|'+v.Binding).digest('hex').toUpperCase();
 app.Pins={[key]:'203.0.113.4'};fs.writeFileSync(book,JSON.stringify(stored));
 events.length=0;await call(exe,['--check-app',...select],1);
 assert.deepEqual(events,[['http','1.1.1.1',443],['trace']]);
 changed=false;await call(exe,['--check-app',...select]);
 console.log('PASS optional public IP pin rejected wrong initial exit before any DNS');
 console.log('PASS no app start on redirect/private exit/wrong DoH, no dial on mismatched/private answer, changed exit stopped before new name');
}
(child?process.argv[2]==='hold-open'?holdOpen():worker():main()).catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{
 for(const s of servers){s.closeAllConnections?.();s.close()}
 if(!child&&temp.startsWith(path.resolve('build/route-test-')))fs.rmSync(temp,{recursive:true,force:true});
});
