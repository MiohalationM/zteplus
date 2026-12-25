(function(){"use strict";
const $=i=>document.getElementById(i),E=(t,x,c)=>{const e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e},B=(x,f,c)=>{const b=E("button",x,c);b.type="button";b.onclick=f;return b},em=(tb,n,x)=>{const r=E("tr"),d=E("td",x,"mt");d.colSpan=n;r.append(d);tb.append(r)};
let S={h:{},sd:[],bm:[],pm:[],u:{},ps:false,ed:false,sdDirty:false,hDirty:false},tm=null;
const msg=(m,er)=>{const t=$("ts");t.textContent=m;t.classList.toggle("er",!!er);t.classList.add("on");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),2600)};
const busy=async(b,f)=>{if(b)b.disabled=true;try{return await f()}finally{if(b)b.disabled=false}};
const po=(p,b)=>api(p,{method:"POST",body:b});
async function api(p,o){o=Object.assign({credentials:"same-origin",headers:{}},o||{});if(o.body&&typeof o.body!="string"&&!(o.body instanceof Blob)){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(o.body)}const r=await fetch(p,o),d=await r.json().catch(()=>({ok:false,error:"响应错误"}));if(r.status==401&&p!="/api/auth/login"&&p!="/api/auth/password"){showA(true);throw new Error("请先登录")}if(!r.ok)throw new Error(d.error||"HTTP "+r.status);return d}
const up=s=>{const d=s/86400|0,h=(s%86400)/3600|0,m=(s%3600)/60|0;return(d?d+"天 ":"")+h+"时"+m+"分"};
const spd=b=>{const u=["bps","Kbps","Mbps","Gbps"];let i=0;b=+b||0;while(b>=1000&&i<3){b/=1000;i++}return(i?b.toFixed(1):Math.round(b))+" "+u[i]};
const byt=b=>{const u=["B","KiB","MiB","GiB","TiB"];let i=0;b=+b||0;while(b>=1024&&i<4){b/=1024;i++}return(i?b.toFixed(i>2?2:1):Math.round(b))+" "+u[i]};
const cntC=a=>{let n=0;for(const p of(a||"").split(",")){const q=p.trim();if(!q)continue;const r=q.split("-"),x=+r[0],y=r.length>1?+r[1]:x;if(!isNaN(x)&&!isNaN(y)&&y>=x)n+=y-x+1}return n};
const cpuT=(a,o)=>{const n=cntC(a)||o||0,l=n==2?"双核":n==1?"单核":n?n+"核":"-";return a?l+" ("+a+")":l};
const pl=(e,t,c)=>{e.textContent=t;e.className="pl "+c};
function showA(ps){clearSlot();S.ps=ps;$("mv").classList.add("hd");$("av").classList.remove("hd");$("ae").textContent="";$("ad").textContent=ps?"请输入管理密码进入控制台。":"首次使用，请设置至少 8 位管理密码。";$("ab").textContent=ps?"登录":"设置密码并进入";clearInterval(tm);tm=null}
function showM(){refreshSlot();$("av").classList.add("hd");$("mv").classList.remove("hd");load(true);if(!tm)tm=setInterval(()=>{if(!document.hidden&&!S.ed)load(false)},5000)}
let saves=Promise.resolve(),revision=0;
async function load(sy){const rev=revision;try{const d=await api("/api/status");if(rev===revision)rend(d,sy)}catch(e){if(rev===revision)msg(e.message,1)}}
const macs=c=>{S.bm=c.bypass_macs||[];S.pm=c.paused_macs||[]};
const sv=(p,ok,sy,cb,b)=>busy(b,()=>saves=saves.then(async()=>{try{const d=await po("/api/config",typeof p=="function"?p():p);revision++;macs(d.config);if(cb)cb();msg(ok);load(sy)}catch(e){revision++;msg(e.message,1);await load(false)}}));
function rend(d,sy){
$("hv").textContent="v"+d.version;const s=d.system||{},dp=d.dataplane||{},dn=d.dns||{},tf=d.traffic||{};
$("sm").textContent=s.model||"ZTE Router";$("sf").textContent=s.firmware||"-";$("sc").textContent=cpuT(s.cpus_allowed,s.cpu_online);$("su").textContent=up(s.uptime_sec||0);
$("st").textContent=s.temp_valid?s.temp_c+" °C":"-";$("sx").textContent=(s.flash_free_mib||0).toFixed(1)+"/"+(s.flash_total_mib||0).toFixed(1)+" MiB";$("sg").textContent="RSS "+((s.go_heap_alloc_kb||0)/1024).toFixed(1)+" MiB";
$("tr").textContent=(tf.iface?tf.iface+" · ":"")+"↓ "+spd(tf.rx_bps)+" / ↑ "+spd(tf.tx_bps);
$("td").textContent="↓ "+byt(tf.daily_rx_bytes)+" / ↑ "+byt(tf.daily_tx_bytes);
$("tf").textContent=(tf.conntrack||0)+(tf.ffe_max?" · FFE "+(tf.ffe_flows||0)+"/"+tf.ffe_max:" · FFE -");
$("mrp").textContent=(s.max_rules_cap||35000).toLocaleString();
const tot=s.mem_total_kb||0,us=s.mem_used_kb||0,pc=tot?Math.min(100,Math.round(us*100/tot)):0;$("mb").style.width=pc+"%";$("sy").textContent=(us/1024).toFixed(1)+"/"+(tot/1024).toFixed(1)+" MiB ("+pc+"%)";
pl($("p4"),dp.ipv4_hijack_active?"DNS 劫持运行":"DNS 劫持关闭",dp.ipv4_hijack_active?"ok":"wn");
pl($("p6"),dp.ipv6_guard_status=="active"?"IPv6 防护开启":dp.ipv6_guard_status=="unavailable"?"IPv6 不可用":"IPv6 防护关闭",dp.ipv6_guard_status=="active"?"ok":dp.ipv6_guard_status=="unavailable"?"bd":"wn");
const pp=$("pp");if(dp.paused_active&&dp.paused_count){pl(pp,"已暂停 "+dp.paused_count+" 台","wn")}else{pp.className="pl wn hd"}
pl($("pc"),dn.ca_loaded?(dn.dot_backoff?"DoT/DoH 回落中":"DoT/DoH 就绪"):"无 CA(UDP 回落)",dn.ca_loaded&&!dn.dot_backoff?"ok":"wn");
const q=dn.queries||0,b=dn.blocked||0;$("mq").textContent=q;$("mB").textContent=b;$("mr").textContent=q?(b*100/q).toFixed(1)+"%":"0%";$("mc").textContent=dn.cache_hits||0;$("ml").textContent=d.adblock_rules||0;
$("dd").textContent=`来源:${d.adblock_source} · DoT:${dn.dot_queries||0} · DoH:${dn.doh_queries||0} · UDP:${dn.udp_queries||0}(回落${dn.udp_fallbacks||0}) · 分流:${dn.split_dns_hits||0} · Hosts:${dn.hosts_hits||0} · 缓存:${dn.cache_entries||0}`;
const tb=$("bb");tb.textContent="";const ls=d.recent_blocked||[];if(!ls.length)em(tb,5,"暂无记录");else for(const x of ls){const r=E("tr");for(const v of[x.time,x.domain,x.qtype,x.client||"-",x.reason])r.append(E("td",v));tb.append(r)}
S.u=d.uu||{};$("uh").textContent=S.u.note||(S.u.supported?(S.u.enabled?"运行中":"已暂停"):"不支持");const ub=$("ub");ub.disabled=!S.u.supported;ub.textContent=S.u.enabled?"暂停释放内存":"恢复运行";ub.className=S.u.enabled?"d":"p";
if(sy&&d.config){const c=d.config,sl=$("cp");if(!sl.options.length&&d.presets)for(const p of d.presets){const o=E("option",p.label);o.value=p.id;sl.append(o)}
$("ch").checked=!!c.dns_hijack;$("c6").checked=!!c.ipv6_dns_guard;$("ca").checked=!!c.adblock_enabled;$("cf").checked=!!c.allow_udp_fallback;
sl.value=c.upstream_preset||"alidns-dot";$("cm").value=c.block_mode||"zero";$("cr").value=String(c.adblock_refresh_hours||0);$("cu").value=c.custom_upstream||"";$("cl").value=c.adblock_url||"";
$("wl").value=(c.whitelist||[]).join("\n");$("bl").value=(c.blacklist||[]).join("\n");$("cw").classList.toggle("hd",sl.value!="custom");
if(!S.hDirty){S.h=Object.assign({},c.hosts||{});rH()}if(!S.sdDirty){S.sd=(c.split_dns||[]).map(x=>({domain:x.domain,upstream:x.upstream}));rSD()}macs(c);rBM();rPM();rW(c.wol_presets||[])}
else if(d.config&&!S.ed){macs(d.config);rBM();rPM()}
rCL(d.clients||[])}
function rSD(){const tb=$("sfb");tb.textContent="";if(!S.sd.length)return em(tb,3,"暂无域名规则");S.sd.forEach((r,i)=>{const tr=E("tr"),td=E("td");td.append(B("删除",()=>{S.sd.splice(i,1);S.sdDirty=true;rSD()},"d"));tr.append(E("td",r.domain),E("td",r.upstream),td);tb.append(tr)})}
function rBM(){const box=$("bms");box.textContent="";for(const m of S.bm){const sp=E("span",null,"ch");sp.append(E("span",m),B("×",()=>sv(()=>({bypass_macs:S.bm.filter(x=>x!=m)}),"已恢复接管 "+m,1)));box.append(sp)}}
function rPM(){const box=$("pms");box.textContent="";for(const m of S.pm){const sp=E("span",null,"ch");sp.append(E("span","已暂停 "+m),B("×",()=>sv(()=>({paused_macs:S.pm.filter(x=>x!=m)}),"已恢复上网 "+m,1)));box.append(sp)}}
function rCL(ls){const tb=$("clb");tb.textContent="";if(!ls.length)return em(tb,4,"暂无在线设备");for(const c of ls){const tr=E("tr"),td=E("td");td.append(B(c.paused?"恢复上网":"暂停上网",()=>sv(()=>({paused_macs:c.paused?S.pm.filter(x=>x!=c.mac):S.pm.concat([c.mac])}),(c.paused?"已恢复上网 ":"已暂停上网 ")+c.mac,1),c.paused?"p":"d"),B(c.bypassed?"恢复接管":"绕过 DNS",()=>sv(()=>({bypass_macs:c.bypassed?S.bm.filter(x=>x!=c.mac):S.bm.concat([c.mac])}),(c.bypassed?"已恢复接管 ":"已绕过 ")+c.mac,1),c.bypassed?"":"d"));tr.append(E("td",c.ip),E("td",c.mac),E("td",c.hostname||"-"),td);tb.append(tr)}}
function rH(){const tb=$("hb");tb.textContent="";const ks=Object.keys(S.h).sort();if(!ks.length)return em(tb,3,"暂无条目");for(const k of ks){const tr=E("tr"),td=E("td");td.append(B("删除",()=>{delete S.h[k];S.hDirty=true;rH()},"d"));tr.append(E("td",k),E("td",S.h[k]),td);tb.append(tr)}}
function rW(ls){const box=$("wp");box.textContent="";for(const p of ls){const sp=E("span",null,"ch");sp.append(E("span",p.name+"("+p.mac+")"),B("唤醒",()=>wol(p.mac,p.name,false)),B("×",()=>sv({wol_presets:ls.filter(i=>i.mac!=p.mac)},"已删除预设",1)));box.append(sp)}}
async function wol(mac,name,save,b){return busy(b,async()=>{try{const d=await po("/api/wol",{mac,name,save});msg("已发送唤醒包 "+d.mac);if(save)load(true)}catch(e){msg(e.message,1)}})}
const lines=v=>v.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
$("af").onsubmit=async e=>{e.preventDefault();$("ae").textContent="";await busy($("ab"),async()=>{try{await po(S.ps?"/api/auth/login":"/api/auth/setup",{password:$("ap").value});$("ap").value="";showM()}catch(r){$("ae").textContent=r.message}})};
$("lb").onclick=()=>busy($("lb"),async()=>{await po("/api/auth/logout").catch(()=>{});showA(true)});$("rb").onclick=()=>busy($("rb"),()=>load(true));
$("cp").onchange=()=>$("cw").classList.toggle("hd",$("cp").value!="custom");
["cu","cl","wl","bl","sfd","sfu","bm","pm","hd","hi","wn","wm","op","np"].forEach(i=>{$(i).onfocus=()=>S.ed=true;$(i).onblur=()=>S.ed=false});
$("sd").onclick=()=>sv({dns_hijack:$("ch").checked,ipv6_dns_guard:$("c6").checked,adblock_enabled:$("ca").checked,adblock_refresh_hours:+$("cr").value||0,allow_udp_fallback:$("cf").checked,upstream_preset:$("cp").value,custom_upstream:$("cu").value.trim(),block_mode:$("cm").value,adblock_url:$("cl").value.trim(),whitelist:lines($("wl").value),blacklist:lines($("bl").value)},"已保存并生效",1,null,$("sd"));
$("ar").onclick=()=>busy($("ar"),async()=>{try{const d=await po("/api/adblock/refresh",{url:$("cl").value.trim()});msg("刷新成功："+d.rules+" 条("+d.elapsed_ms+"ms)");load(false)}catch(e){msg(e.message,1)}});
$("sfa").onclick=()=>{const d=$("sfd").value.trim().toLowerCase().replace(/^\.+|\.+$/g,""),u=$("sfu").value.trim();if(!d||!u)return msg("请输入域名后缀和上游 DNS",1);const i=S.sd.findIndex(x=>x.domain==d);if(i>=0)S.sd[i].upstream=u;else S.sd.push({domain:d,upstream:u});S.sdDirty=true;$("sfd").value=$("sfu").value="";rSD()};
$("sfs").onclick=()=>sv({split_dns:S.sd},"域名规则已保存",1,()=>{S.sdDirty=false},$("sfs"));
$("ba").onclick=()=>{const m=$("bm").value.trim();if(!m)return msg("请输入 MAC 地址",1);sv(()=>({bypass_macs:S.bm.concat([m])}),"已添加绕过",1,()=>{$("bm").value=""},$("ba"))};
$("pa").onclick=()=>{const m=$("pm").value.trim();if(!m)return msg("请输入 MAC 地址",1);sv(()=>({paused_macs:S.pm.concat([m])}),"已暂停上网",1,()=>{$("pm").value=""},$("pa"))};
$("ha").onclick=()=>{const d=$("hd").value.trim().toLowerCase(),ip=$("hi").value.trim();if(!d||!ip)return msg("请输入域名和 IP",1);S.h[d]=ip;S.hDirty=true;$("hd").value=$("hi").value="";rH()};
$("sh").onclick=()=>sv({hosts:S.h},"Hosts 已保存",1,()=>{S.hDirty=false},$("sh"));
$("ws").onclick=()=>wol($("wm").value,$("wn").value,false,$("ws"));$("wv").onclick=()=>wol($("wm").value,$("wn").value,true,$("wv"));
$("ub").onclick=()=>busy($("ub"),async()=>{try{await po("/api/uu",{enabled:!S.u.enabled});msg(S.u.enabled?"已暂停 UU 插件":"已恢复 UU 插件");load(false)}catch(e){msg(e.message,1)}});
$("pb").onclick=()=>busy($("pb"),async()=>{try{await po("/api/auth/password",{old_password:$("op").value,new_password:$("np").value});$("op").value=$("np").value="";msg("密码已更新")}catch(e){msg(e.message,1)}});
$("ex").onclick=()=>busy($("ex"),async()=>{try{const r=await fetch("/api/config/export",{credentials:"same-origin"});if(r.status==401){showA(true);throw new Error("请先登录")}if(!r.ok)throw new Error("HTTP "+r.status);const u=URL.createObjectURL(await r.blob()),a=E("a");a.href=u;a.download="zteplus-lite-config.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),1e3);msg("已导出脱敏配置")}catch(e){msg(e.message,1)}});
// RPKG single slot (lean v1).
const L={rev:0,sid:""},info=$("si"),edit=$("se"),err=$("ser"),pkg=$("spkg"),pub=$("spub"),preview=$("spr");
function clearPack(){preview.textContent="";pkg.value=pub.value=""}
function clearSlot(){L.rev++;L.sid="";clearTimeout(L.timer);L.busy=false;info.textContent=edit.textContent=err.textContent="";clearPack();$("scn").value=$("scr").value=$("scs").value=$("scc").value="";$("scf").value="config.conf";$("sca").checked=false;$("sscr").open=false}
function slotAPI(op,body,hdr){return api("/api/slot"+(op?"/"+op:""),{method:op&&op!="logs"?"POST":"GET",body,headers:hdr||{},cache:"no-store",redirect:"error"})}
async function refreshSlot(){
 if(L.busy)return;
 const rev=++L.rev;clearTimeout(L.timer);
 try{
  const d=await slotAPI();if(rev!=L.rev)return;
  info.textContent="";$("simp").hidden=$("sscr").hidden=!d.available;
  if(!d.available)info.append(E("div",d.reason||"单槽暂不可用","nt"));
  if(!d.item){if(d.available)info.append(E("div","当前为空槽，可上传 "+(d.arch||"当前架构")+" / any 格式的 .rpkg 插件","mt"));return}
  renderSlot(d.item,d.available)
 }catch(e){if(rev==L.rev){err.textContent="未刷新："+e.message;L.timer=setTimeout(refreshSlot,5000)}}
}
async function slotPost(op,data,hdr){
 if(L.busy)return;
 L.busy=true;const rev=++L.rev;clearTimeout(L.timer);err.textContent="";
 try{await slotAPI(op,data,hdr);if(rev!=L.rev)return;clearPack();edit.textContent="";L.sid="";$("simp").open=$("sscr").open=false;msg("操作已完成")}
 catch(e){if(rev==L.rev)err.textContent=e.message}
 finally{if(rev==L.rev){L.busy=false;refreshSlot()}}
}
$("scheck").onclick=()=>busy($("scheck"),async()=>{
 const p=pkg.files[0],k=pub.files[0];err.textContent="";
 if(!p||!/\.rpkg$/i.test(p.name)||p.size>4*1024*1024)return err.textContent="请选择有效的 .rpkg 文件（≤ 4 MiB）";
 const hdr={"Content-Type":"application/octet-stream"};
 if(k)hdr["X-RPKG-Pubkey"]=(await k.text()).trim();
 await slotPost("install",p,hdr)
});
$("scb").onclick=()=>busy($("scb"),async()=>{
 err.textContent="";const rs=$("scr").value;
 if(!rs.trim())return err.textContent="请填写启动脚本 run.sh";
 const b={name:$("scn").value.trim(),run_script:rs,stop_script:$("scs").value,config_file:$("scf").value.trim()||"config.conf",config_raw:$("scc").value,autostart:$("sca").checked};
 if(L.sid)b.id=L.sid;
 await slotPost("script",b)
});
function renderSlot(i,avail){
 const sig={verified:"已验签",signed_unverified:"带签名（未核验公钥）",unsigned:"未签名"}[i.signature_status]||i.signature_status;
 info.append(E("b",i.name+" · v"+i.version+" · "+(i.running?"运行中":"已停止")+" ("+sig+")"));
 info.append(E("div","ID "+i.id+" · 架构 "+i.arch+" · 内存软上限 "+i.memory_mb+" MiB"+(i.rss_bytes?" · 当前 RSS "+(i.rss_bytes/1048576).toFixed(1)+" MiB":"")+" · 开机自启"+(i.autostart?"开":"关"),"mt"));
 if(i.last_error)info.append(E("div",i.last_error,"err"));
 const btns=E("div",null,"rw mt9");
 if(i.running){L.timer=setTimeout(refreshSlot,8000);btns.append(B("停止",()=>slotPost("stop",{})))}
 else if(avail)btns.append(B("启动",()=>slotPost("start",{}),"p"));
 btns.append(B("配置",()=>slotConfig(i)));
 if(i.run_script&&avail)btns.append(B("编辑脚本",()=>{L.sid=i.id;$("scn").value=i.name||"";$("scf").value=i.config_file||"config.conf";$("scr").value=i.run_script;$("scs").value=i.stop_script||"";$("scc").value=i.config_raw||"";$("sca").checked=!!i.autostart;$("sscr").open=true;$("sscr").scrollIntoView({behavior:"smooth",block:"nearest"})}));
 btns.append(B("日志",async()=>{try{const r=await slotAPI("logs");edit.textContent="";edit.append(E("pre",r.logs||"（暂无日志输出）","mt"))}catch(e){err.textContent=e.message}}));
 if(i.rollback_available)btns.append(B("回退 "+i.previous_version,()=>{if(confirm("回退到 "+i.previous_version+"？"))slotPost("rollback",{})}));
 btns.append(B("卸载",()=>{if(confirm("卸载并清空插件数据？"))slotPost("remove",{})},"d"));
 info.append(btns)
}
function slotConfig(i){
 const cf=i.config_file||"main.json",isJ=/\.json$/i.test(cf);
 edit.textContent="";const f=E("form"),ta=E("textarea"),auto=E("input"),lb=E("label","开机自启");
 ta.rows=6;ta.value=i.config_raw||(isJ?"{}":"");auto.type="checkbox";auto.checked=!!i.autostart;lb.prepend(auto);
 const save=E("button","保存配置","p");save.type="submit";
 f.append(E("label","配置"+(isJ?" JSON":"文本")+" ("+cf+")"),ta,lb,save,B("取消",()=>edit.textContent=""));
 f.onsubmit=e=>{e.preventDefault();slotPost("config",{config_raw:ta.value,autostart:auto.checked})};
 edit.append(f)
}
$("srefresh").onclick=()=>{err.textContent="";refreshSlot()};
api("/api/auth/status").then(d=>{if(d.authenticated)showM();else showA(d.password_set)}).catch(e=>msg(e.message,1));
})();
