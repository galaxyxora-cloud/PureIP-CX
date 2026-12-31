// Only the HTTP proof reaches another socket, the app's own loopback listener.
// All other requests are answered here. No real domain lookup or VPN is needed.
const net=require('node:net'),cp=require('node:child_process'),assert=require('node:assert/strict'),path=require('node:path');
const fs=require('node:fs'),crypto=require('node:crypto');
const servers=[],seen=[],controls=[];
function listen(handle,host='127.0.0.1'){
 const srv=net.createServer(s=>{s.on('error',()=>{});s.setTimeout(6000,()=>s.destroy());handle(s)});
 servers.push(srv);
 return new Promise((resolve,reject)=>{srv.once('error',reject);srv.listen(0,host,()=>resolve(srv.address().port))});
}
function reply(s,tag){
 seen.push(tag);
 s.end('HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: '+(tag.length+1)+'\r\n\r\n'+tag+'\n');
}
function web(s){
 s.once('data',data=>{
  const line=data.toString().split('\r\n')[0];
  const tunnel=line.match(/^CONNECT 127\.0\.0\.1:(\d+) HTTP\/1\.1$/);
  if(tunnel){
   const peer=net.createConnection({host:'127.0.0.1',port:+tunnel[1]},()=>{
    s.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    s.pipe(peer).pipe(s);
   });
   s.on('close',()=>peer.destroy());peer.on('error',()=>s.destroy());return;
  }
  if(line==='CONNECT 1.1.1.1:443 HTTP/1.1')controls.push('http');
  if(line.startsWith('GET http://vpn-fixture.invalid/ '))reply(s,'http');else s.destroy();
 });
}
function socks(s){
 s.once('data',buf=>{
  if(buf[0]!==5)return s.destroy();
  s.write(Buffer.from([5,0]));
  s.once('data',d=>{
   if(d[3]===1){
    assert.deepEqual([...d],[5,1,0,1,1,1,1,1,1,187]);
    controls.push('socks5');return s.destroy();
   }
   assert.deepEqual([...d.subarray(0,4)],[5,1,0,3]);
   assert.equal(d.subarray(5,5+d[4]).toString(),'vpn-fixture.invalid');
   assert.equal(d.readUInt16BE(5+d[4]),80);
   s.write(Buffer.from([5,0,0,1,127,0,0,1,1,1]));
   s.once('data',b=>{assert(b.toString().startsWith('GET / '));reply(s,'socks5')});
  });
 });
}
function execute(file,args){
 return new Promise((resolve,reject)=>cp.execFile(file,args,{timeout:27000,windowsHide:true},(err,out,stderr)=>{
  if(err)return reject(Error(out+'\n'+stderr+'\n'+err.message));
  resolve(out);
 }));
}
async function main(){
 const ports=await Promise.all([listen(web),listen(socks),listen(s=>s.once('data',()=>s.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'))),
  listen(s=>s.once('data',()=>s.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n'))),
  listen(s=>s.once('data',()=>s.end(Buffer.from([5,255]))))]);
 if(!process.argv[2]){
  try{ports.push(await listen(web,'::1'))}catch(e){if(!['EADDRNOTAVAIL','EAFNOSUPPORT'].includes(e.code))throw e;console.log('SKIP IPv6 disabled on this computer')}
 }
 if(process.argv[2]){
  const file=path.resolve(process.argv[2]);
  for(const [index,scheme] of ['http','socks5h'].entries()){
   const args=['--run','--proxy',scheme+'://127.0.0.1:'+ports[index],'--','curl.exe','--disable','--silent','--show-error','--fail','--max-time','5','http://vpn-fixture.invalid/'];
   await assert.rejects(execute(file,args));
  }
  // Exercise saved aliases with the real Windows entry point. Keep the test
  // installation separate so it can never write beside the user's executable.
  const tmp=fs.mkdtempSync(path.resolve('build','vpn-cli-'));
  const copy=path.join(tmp,path.basename(file)),data=path.join(tmp,'CX-Data'),book=path.join(data,'vpn-favorites.json');
  fs.copyFileSync(file,copy,fs.constants.COPYFILE_EXCL);
  fs.mkdirSync(data);
  // Windows reports the resolved path for a listener launched through a junction.
  const binding=crypto.createHash('sha256').update('exe|'+fs.realpathSync.native(process.execPath).toUpperCase()).digest('hex').toUpperCase();
  const saved=[
   {Id:'localhttp',Name:'工作代理',Kind:'http',Port:ports[0],Binding:binding},
   {Id:'localsocks',Name:'Other Proxy',Kind:'socks5',Port:ports[1],Binding:binding},
   {Id:'replaced',Name:'Stale',Kind:'http',Port:ports[0],Binding:'0'.repeat(64)}
  ];
  fs.writeFileSync(book,JSON.stringify({Version:1,Saved:saved}),{flag:'wx'});
  const text=await execute(copy,['--list-vpns']);
  for(const record of saved)assert(text.includes(record.Id));
  const curl=['--','curl.exe','--disable','--silent','--show-error','--fail','--max-time','5','http://vpn-fixture.invalid/'];
  for(const [idx,alias] of ['工作代理','localsocks'].entries()){
   await assert.rejects(execute(copy,['--run','--vpn',alias,...curl]));
  }
  await assert.rejects(execute(copy,['--run','--vpn','replaced',...curl]));
  await execute(copy,['--list-apps']);
  await assert.rejects(execute(copy,['--run','--local-app','missing',...curl]));
  assert.deepEqual(controls,['http','socks5','http','socks5']);
  assert.deepEqual(seen,[]);
  assert.deepEqual(JSON.parse(fs.readFileSync(book,'utf8')).Saved,saved);
  console.log('PASS packaged CLI, both local providers, saved names and IDs, stale binding, missing app and failed DNS refused');
 }else{
  process.env.CX_VPN_TEST_CLIENT=process.execPath;
  const out=await execute(path.resolve('build','suite.exe'),['vpn',...ports.map(String)]);
  assert.deepEqual(controls,['http','http','socks5','socks5',...(ports.length>5?['http']:[])]);
  assert.deepEqual(seen,[]);assert(out.includes('PASS standalone'));console.log(out.trim());
 }
}
main().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{for(const s of servers)s.close()});
