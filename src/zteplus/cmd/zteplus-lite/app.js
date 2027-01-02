(function(){"use strict";
const $=i=>document.getElementById(i),T=(i,v)=>($(i).textContent=v),V=(i,v)=>v==null?$(i).value:($(i).value=v),C=(...a)=>a.forEach(i=>V(i,"")),H=(i,f)=>$(i).classList.toggle("hd",!!f),Z=i=>{const e=$(i);e.textContent="";return e},K=(i,f)=>($(i).onclick=()=>busy($(i),f)),F=v=>(v||0).toFixed(1),M=k=>F((k||0)/1024),E=(t,x,c)=>{const e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e},B=(x,f,c)=>{const b=E("button",x,c);b.type="button";b.onclick=f;return b},em=(tb,n,x)=>{const r=E("tr"),d=E("td",x,"mt");d.colSpan=n;r.append(d);tb.append(r)},ch=(b,t,...a)=>{const s=E("span",null,"ch");s.append(E("span",t),...a);b.append(s)};
const AE={"invalid password":"密码错误，请输入 ZTEPlus 面板密码（非原厂或 Wi-Fi 密码）","current password incorrect":"当前面板密码错误","too many failed attempts, retry in 60s":"输错过多，请 60 秒后重试","password must be at least 8 characters":"面板密码至少 8 位","password already configured":"面板密码已设置，请登录"};
let S={h:{},sd:[],bm:[],pm:[],u:{},d:null,si:null,le:"",ps:0,ed:0,sdDirty:0,hDirty:0},tm=null;
const msg=(m,er)=>{if(er&&m)S.le=String(m);const t=$("ts");t.textContent=m;t.classList.toggle("er",!!er);t.classList.add("on");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),2600)};
const busy=async(b,f)=>{if(b)b.disabled=true;try{return await f()}finally{if(b)b.disabled=false}};
const po=(p,b)=>api(p,{method:"POST",body:b});
async function api(p,o){o={credentials:"same-origin",headers:{},...o};if(o.body&&typeof o.body!="string"&&!(o.body instanceof Blob)){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(o.body)}const r=await fetch(p,o),d=await r.json().catch(()=>({ok:false,error:"响应错误"}));if(r.status==401&&p!="/api/auth/login"&&p!="/api/auth/password"){showA(1);throw new Error("请先登录")}if(!r.ok)throw new Error(AE[d.error]||d.error||"HTTP "+r.status);return d}
const up=s=>{const d=s/86400|0,h=(s%86400)/3600|0,m=(s%3600)/60|0;return(d?d+"天 ":"")+h+"时"+m+"分"};
const ft=s=>{if(!s||s.length<10)return s||"-";const d=new Date(s);return isNaN(d)?s:d.toLocaleTimeString("zh-CN",{hour12:false})};
const spd=b=>{const u=["bps","Kbps","Mbps","Gbps"];let i=0;b=+b||0;while(b>=1000&&i<3){b/=1000;i++}return(i?b.toFixed(1):Math.round(b))+" "+u[i]};
const byt=b=>{const u=["B","KiB","MiB","GiB","TiB"];let i=0;b=+b||0;while(b>=1024&&i<4){b/=1024;i++}return(i?b.toFixed(i>2?2:1):Math.round(b))+" "+u[i]};
const cntC=a=>{let n=0;for(const p of(a||"").split(",")){const q=p.trim();if(!q)continue;const r=q.split("-"),x=+r[0],y=r.length>1?+r[1]:x;if(!isNaN(x)&&!isNaN(y)&&y>=x)n+=y-x+1}return n};
const cpuT=(a,o)=>{const n=cntC(a)||o||0,l=n==2?"双核":n==1?"单核":n?n+"核":"-";return a?l+" ("+a+")":l};
const pl=(e,t,c)=>{e.textContent=t;e.className="pl "+c};
function showA(ps){clearSlot();S.d=null;S.le="";S.ps=!!ps;H("mv",1);H("av",0);T("ae","");T("ad",S.ps?"请输入 ZTEPlus 面板密码（非原厂或 Wi-Fi 密码）。":"首次使用，请创建至少 8 位 ZTEPlus 面板密码（独立于原厂与 Wi-Fi 密码）。");T("ab",S.ps?"登录":"设置密码并进入");const p=$("ap"),c=$("ac");p.autocomplete=S.ps?"current-password":"new-password";p.type=c.type="password";p.value=c.value="";T("at","显示");H("acw",S.ps);c.required=!S.ps;H("ah",!S.ps);clearInterval(tm);tm=null}
function showM(){refreshSlot();H("av",1);H("mv",0);load(1);if(!tm)tm=setInterval(()=>{if(!document.hidden&&!S.ed)load(0)},5000)}
let saves=Promise.resolve(),revision=0;
async function load(sy){const rev=revision;try{const d=await api("/api/status");if(rev===revision)rend(d,sy)}catch(e){if(rev===revision)msg(e.message,1)}}
const macs=c=>{S.bm=c.bypass_macs||[];S.pm=c.paused_macs||[]};
const sv=(p,ok,sy,cb,b)=>busy(b,()=>saves=saves.then(async()=>{try{const d=await po("/api/config",typeof p=="function"?p():p);revision++;macs(d.config);if(cb)cb();msg(ok);load(sy)}catch(e){revision++;msg(e.message,1);await load(0)}}));
function rend(d,sy){
S.d=d;
T("hv","v"+d.version);const s=d.system||{},dp=d.dataplane||{},dn=d.dns||{},tf=d.traffic||{};
T("sm",s.model||"ZTE Router");T("sf",s.firmware||"-");T("sc",cpuT(s.cpus_allowed,s.cpu_online));T("su",up(s.uptime_sec||0));
T("st",s.temp_valid?s.temp_c+" °C":"-");T("sx",F(s.flash_free_mib)+"/"+F(s.flash_total_mib)+" MiB");T("sg","RSS "+M(s.go_heap_alloc_kb)+" MiB");
T("tr",(tf.iface?tf.iface+" · ":"")+"↓ "+spd(tf.rx_bps)+" / ↑ "+spd(tf.tx_bps));
T("td","↓ "+byt(tf.daily_rx_bytes)+" / ↑ "+byt(tf.daily_tx_bytes));
T("tf",(tf.conntrack||0)+(tf.ffe_max?" · FFE "+(tf.ffe_flows||0)+"/"+tf.ffe_max:" · FFE -"));
T("mrp",(s.max_rules_cap||35000).toLocaleString());
const tot=s.mem_total_kb||0,us=s.mem_used_kb||0,pc=tot?Math.min(100,Math.round(us*100/tot)):0;$("mb").style.width=pc+"%";T("sy",M(us)+"/"+M(tot)+" MiB ("+pc+"%)");
pl($("p4"),dp.ipv4_hijack_active?"DNS 劫持运行":"DNS 劫持关闭",dp.ipv4_hijack_active?"ok":"wn");
pl($("p6"),dp.ipv6_guard_status=="active"?"IPv6 防护开启":dp.ipv6_guard_status=="unavailable"?"IPv6 不可用":"IPv6 防护关闭",dp.ipv6_guard_status=="active"?"ok":dp.ipv6_guard_status=="unavailable"?"bd":"wn");
const pp=$("pp");if(dp.paused_active&&dp.paused_count)pl(pp,"已暂停 "+dp.paused_count+" 台","wn");else pp.className="pl wn hd";
pl($("pc"),dn.ca_loaded?(dn.dot_backoff?"DoT/DoH 回落中":"DoT/DoH 就绪"):"无 CA(UDP 回落)",dn.ca_loaded&&!dn.dot_backoff?"ok":"wn");
const q=dn.queries||0,b=dn.blocked||0;T("mq",q);T("mB",b);T("mr",q?F(b*100/q)+"%":"0%");T("mc",dn.cache_hits||0);T("ml",d.adblock_rules||0);
T("dd",`来源:${d.adblock_source} · DoT:${dn.dot_queries||0} · DoH:${dn.doh_queries||0} · UDP:${dn.udp_queries||0}(回落${dn.udp_fallbacks||0}) · 分流:${dn.split_dns_hits||0} · Hosts:${dn.hosts_hits||0} · 缓存:${dn.cache_entries||0}`);
const tb=Z("bb"),ls=d.recent_blocked||[];if(!ls.length)em(tb,5,"暂无记录");else for(const x of ls){const r=E("tr");for(const v of[ft(x.time),x.domain,x.qtype,x.client||"-",x.reason])r.append(E("td",v));tb.append(r)}
S.u=d.uu||{};T("uh",S.u.note||(S.u.supported?(S.u.enabled?"运行中":"已暂停"):"不支持"));const ub=$("ub");ub.disabled=!S.u.supported;ub.textContent=S.u.enabled?"暂停释放内存":"恢复运行";ub.className=S.u.enabled?"d":"p";
if(sy&&d.config){const c=d.config,sl=$("cp");if(!sl.options.length&&d.presets)for(const p of d.presets){const o=E("option",p.label);o.value=p.id;sl.append(o)}
$("ch").checked=!!c.dns_hijack;$("c6").checked=!!c.ipv6_dns_guard;$("ca").checked=!!c.adblock_enabled;$("cf").checked=!!c.allow_udp_fallback;
sl.value=c.upstream_preset||"alidns-dot";V("cm",c.block_mode||"zero");V("cr",String(c.adblock_refresh_hours||0));V("cu",c.custom_upstream||"");V("cl",c.adblock_url||"");
V("wl",(c.whitelist||[]).join("\n"));V("bl",(c.blacklist||[]).join("\n"));H("cw",sl.value!="custom");
if(!S.hDirty){S.h={...c.hosts};rH()}if(!S.sdDirty){S.sd=(c.split_dns||[]).map(x=>({domain:x.domain,upstream:x.upstream}));rSD()}macs(c);rBM();rPM();rW(c.wol_presets||[])}
else if(d.config&&!S.ed){macs(d.config);rBM();rPM()}
rCL(d.clients||[])}
const row=(tb,c,a)=>{const tr=E("tr"),td=E("td");td.append(...a);tr.append(...c.map(v=>E("td",v)),td);tb.append(tr)};
function rSD(){const tb=Z("sfb");if(!S.sd.length)return em(tb,3,"暂无域名规则");S.sd.forEach((r,i)=>row(tb,[r.domain,r.upstream],[B("删除",()=>{S.sd.splice(i,1);S.sdDirty=1;rSD()},"d")]))}
const tog=(k,f,m,has,ok)=>sv(()=>({[k]:has?S[f].filter(x=>x!=m):S[f].concat([m])}),ok+" "+m,1);
function rBM(){const b=Z("bms");for(const m of S.bm)ch(b,m,B("×",()=>tog("bypass_macs","bm",m,1,"已恢复接管")))}
function rPM(){const b=Z("pms");for(const m of S.pm)ch(b,"已暂停 "+m,B("×",()=>tog("paused_macs","pm",m,1,"已恢复上网")))}
function rCL(ls){const tb=Z("clb");if(!ls.length)return em(tb,4,"暂无在线设备");for(const c of ls)row(tb,[c.ip,c.mac,c.hostname||"-"],[B(c.paused?"恢复上网":"暂停上网",()=>tog("paused_macs","pm",c.mac,c.paused,c.paused?"已恢复上网":"已暂停上网"),c.paused?"p":"d"),B(c.bypassed?"恢复接管":"绕过 DNS",()=>tog("bypass_macs","bm",c.mac,c.bypassed,c.bypassed?"已恢复接管":"已绕过"),c.bypassed?"":"d")])}
function rH(){const tb=Z("hb"),ks=Object.keys(S.h).sort();if(!ks.length)return em(tb,3,"暂无条目");for(const k of ks)row(tb,[k,S.h[k]],[B("删除",()=>{delete S.h[k];S.hDirty=1;rH()},"d")])}
function rW(ls){const b=Z("wp");for(const p of ls)ch(b,p.name+"("+p.mac+")",B("唤醒",()=>wol(p.mac,p.name,0)),B("×",()=>sv({wol_presets:ls.filter(i=>i.mac!=p.mac)},"已删除预设",1)))}
async function wol(mac,name,save,b){return busy(b,async()=>{try{const d=await po("/api/wol",{mac,name,save:!!save});msg("已发送唤醒包 "+d.mac);if(save)load(1)}catch(e){msg(e.message,1)}})}
const lines=v=>v.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
$("at").onclick=()=>{const s=$("ap").type=="password";$("ap").type=$("ac").type=s?"text":"password";T("at",s?"隐藏":"显示")};
$("af").onsubmit=async e=>{e.preventDefault();T("ae","");const p=V("ap");if(!S.ps&&p!=V("ac"))return T("ae","两次输入的面板密码不一致，请核对");await busy($("ab"),async()=>{try{await po(S.ps?"/api/auth/login":"/api/auth/setup",{password:p});C("ap","ac");$("ap").type=$("ac").type="password";T("at","显示");showM()}catch(r){T("ae",r.message)}})};
K("lb",async()=>{await po("/api/auth/logout").catch(()=>{});showA(1)});K("rb",()=>load(1));
$("cp").onchange=()=>H("cw",V("cp")!="custom");
["cu","cl","wl","bl","sfd","sfu","bm","pm","hd","hi","wn","wm","op","np","np2"].forEach(i=>{$(i).onfocus=()=>S.ed=1;$(i).onblur=()=>S.ed=0});
$("sd").onclick=()=>sv(()=>({dns_hijack:$("ch").checked,ipv6_dns_guard:$("c6").checked,adblock_enabled:$("ca").checked,adblock_refresh_hours:+V("cr")||0,allow_udp_fallback:$("cf").checked,upstream_preset:V("cp"),custom_upstream:V("cu").trim(),block_mode:V("cm"),adblock_url:V("cl").trim(),whitelist:lines(V("wl")),blacklist:lines(V("bl"))}),"已保存并生效",1,null,$("sd"));
K("ar",async()=>{try{const d=await po("/api/adblock/refresh",{url:V("cl").trim()});msg("刷新成功："+d.rules+" 条("+d.elapsed_ms+"ms)");load(0)}catch(e){msg(e.message,1)}});
$("ax").onclick=()=>sv({adblock_url:""},"已清空订阅",0,()=>C("cl"),$("ax"));
$("sfa").onclick=()=>{const d=V("sfd").trim().toLowerCase().replace(/^\.+|\.+$/g,""),u=V("sfu").trim();if(!d||!u)return msg("请输入域名后缀和上游 DNS",1);const i=S.sd.findIndex(x=>x.domain==d);if(i>=0)S.sd[i].upstream=u;else S.sd.push({domain:d,upstream:u});S.sdDirty=1;C("sfd","sfu");rSD()};
$("sfs").onclick=()=>sv({split_dns:S.sd},"域名规则已保存",1,()=>{S.sdDirty=0},$("sfs"));
const addM=(k,f,id,bt,ok)=>{const m=V(id).trim();if(!m)return msg("请输入 MAC 地址",1);sv(()=>({[k]:S[f].concat([m])}),ok,1,()=>C(id),$(bt))};
$("ba").onclick=()=>addM("bypass_macs","bm","bm","ba","已添加绕过");
$("pa").onclick=()=>addM("paused_macs","pm","pm","pa","已暂停上网");
$("ha").onclick=()=>{const d=V("hd").trim().toLowerCase(),ip=V("hi").trim();if(!d||!ip)return msg("请输入域名和 IP",1);S.h[d]=ip;S.hDirty=1;C("hd","hi");rH()};
$("sh").onclick=()=>sv({hosts:S.h},"Hosts 已保存",1,()=>{S.hDirty=0},$("sh"));
$("ws").onclick=()=>wol(V("wm"),V("wn"),0,$("ws"));$("wv").onclick=()=>wol(V("wm"),V("wn"),1,$("wv"));
K("ub",async()=>{try{await po("/api/uu",{enabled:!S.u.enabled});msg(S.u.enabled?"已暂停 UU 插件":"已恢复 UU 插件");load(0)}catch(e){msg(e.message,1)}});
K("pb",async()=>{const n=V("np");if(n!=V("np2"))return msg("两次输入的新面板密码不一致，请核对",1);if(n.length<8)return msg("新面板密码至少 8 位",1);try{await po("/api/auth/password",{old_password:V("op"),new_password:n});C("op","np","np2");msg("密码已更新")}catch(e){msg(e.message,1)}});
K("ex",async()=>{try{const r=await fetch("/api/config/export",{credentials:"same-origin"});if(r.status==401){showA(1);throw new Error("请先登录")}if(!r.ok)throw new Error("HTTP "+r.status);const u=URL.createObjectURL(await r.blob()),a=E("a");a.href=u;a.download="zteplus-lite-config.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),1e3);msg("已导出脱敏配置")}catch(e){msg(e.message,1)}});
const mkRd=()=>{const m={};let n=0;return t=>String(t||"").replace(/[\r\n\t]+/g," ").replace(/(https?:\/\/)[^/\s@]+@/gi,"$1<redacted>@").replace(/(https?:\/\/[^\s"'`?#]+)[?#]\S*/gi,"$1?<redacted>").replace(/\b(Bearer|Basic)\s+\S{6,}/gi,"$1 <redacted>").replace(/(["']?(?:pass\w*|pwd|token|access_token|secret|api_?key|cookie|authorization)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|\S+)/gi,"$1<redacted>").replace(/\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi,"<mac>").replace(/\b(\d{1,3}\.){3}\d{1,3}\b/g,x=>x=="127.0.0.1"?"<loopback>":x=="0.0.0.0"?"<any>":(m[x]||(m[x]="<ip-"+(++n)+">"))).replace(/\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(?:\/\d{1,3})?/gi,x=>x.includes("::")||x.split(":").length>3?"<ipv6>":x).slice(0,180)};
$("dg").onclick=async()=>{const d=S.d;if(!d)return msg("暂无状态",1);const r=mkRd(),s=d.system||{},p=d.dataplane||{},n=d.dns||{},f=d.traffic||{},ls=["### ZTEPlus-Lite 脱敏排障摘要",`- v${d.version||"?"} · ${r(s.model||"未知")} · ${r(s.firmware||"-")}`,`- 运行 ${up(s.uptime_sec||0)} · ${cpuT(s.cpus_allowed,s.cpu_online)} · 内存 ${M(s.mem_used_kb)}/${M(s.mem_total_kb)}M · ${r((s.flash_path||"/status").replace(/^(\/[^/]+).*/,"$1"))} ${(s.flash_free_mib||0).toFixed(2)}/${F(s.flash_total_mib)}M`,`- 网络 ${r(f.iface||"-")} · ct=${f.conntrack||0}${f.ffe_max?` · FFE=${f.ffe_flows||0}/${f.ffe_max}`:""}`,`- DNS 劫持=${p.ipv4_hijack_active?1:0} v6=${r(p.ipv6_guard_status||"-")} CA=${n.ca_loaded?1:0} 回落=${n.dot_backoff?1:0} 规则=${d.adblock_rules||0}(${r(d.adblock_source||"-")}) DoT/DoH/UDP=${n.dot_queries||0}/${n.doh_queries||0}/${n.udp_queries||0}(${n.udp_fallbacks||0})`];if(S.si){const i=S.si;ls.push(`- 插件 ${r(i.id)} v${r(i.version)}(${i.running?"运行":"停止"},${r(i.arch||"-")})${i.last_error?" 异常:"+r(i.last_error):""}`)}if(S.le)ls.push("- 报错 "+r(S.le));ls.push("> 已抹除真实 IP/MAC/凭据，发送前请复核。");const x=ls.join("\n");try{if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(x);else{const a=E("textarea");a.value=x;a.style="position:fixed;opacity:0";document.body.append(a);a.select();const ok=document.execCommand("copy");a.remove();if(!ok)throw 0}msg("已复制排障摘要")}catch{msg("复制失败，请导出配置",1)}};
const L={rev:0,sid:""},info=$("si"),edit=$("se"),err=$("ser"),pkg=$("spkg"),pub=$("spub");
function clearPack(){T("spr","");pkg.value=pub.value=""}
function clearSlot(){L.rev++;L.sid="";S.si=null;clearTimeout(L.timer);L.busy=0;info.textContent=edit.textContent=err.textContent="";clearPack();C("scn","scr","scs","scc");V("scf","config.conf");$("sca").checked=false;$("sscr").open=false}
const slotAPI=(op,body,hdr)=>api("/api/slot"+(op?"/"+op:""),{method:op&&op!="logs"?"POST":"GET",body,headers:hdr||{},cache:"no-store",redirect:"error"});
async function refreshSlot(){if(L.busy)return;const rev=++L.rev;clearTimeout(L.timer);try{const d=await slotAPI();if(rev!=L.rev)return;info.textContent="";$("simp").hidden=$("sscr").hidden=!d.available;if(!d.available)info.append(E("div",d.reason||"单槽暂不可用","nt"));if(!d.item){S.si=null;if(d.available)info.append(E("div","当前为空槽，可上传 "+(d.arch||"当前架构")+" / any 格式的 .rpkg 插件","mt"));return}S.si=d.item;renderSlot(d.item,d.available)}catch(e){if(rev==L.rev){err.textContent="未刷新："+e.message;L.timer=setTimeout(refreshSlot,5000)}}}
async function slotPost(op,data,hdr){if(L.busy)return;L.busy=1;const rev=++L.rev;clearTimeout(L.timer);err.textContent="";try{await slotAPI(op,data,hdr);if(rev!=L.rev)return;clearPack();edit.textContent="";L.sid="";$("simp").open=$("sscr").open=false;msg("操作已完成")}catch(e){if(rev==L.rev)err.textContent=e.message}finally{if(rev==L.rev){L.busy=0;refreshSlot()}}}
K("scheck",async()=>{const p=pkg.files[0],k=pub.files[0];err.textContent="";if(!p||!/\.rpkg$/i.test(p.name)||p.size>4*1024*1024)return err.textContent="请选择有效的 .rpkg 文件（≤ 4 MiB）";const h={"Content-Type":"application/octet-stream"};if(k)h["X-RPKG-Pubkey"]=(await k.text()).trim();await slotPost("install",p,h)});
K("scb",async()=>{err.textContent="";const rs=V("scr");if(!rs.trim())return err.textContent="请填写启动脚本 run.sh";const b={name:V("scn").trim(),run_script:rs,stop_script:V("scs"),config_file:V("scf").trim()||"config.conf",config_raw:V("scc"),autostart:$("sca").checked};if(L.sid)b.id=L.sid;await slotPost("script",b)});
function renderSlot(i,avail){const sig={verified:"已验签",signed_unverified:"带签名（未核验公钥）",unsigned:"未签名"}[i.signature_status]||i.signature_status;info.append(E("b",`${i.name} · v${i.version} · ${i.running?"运行中":"已停止"} (${sig})`),E("div",`ID ${i.id} · 架构 ${i.arch} · 内存软上限 ${i.memory_mb} MiB${i.rss_bytes?" · 当前 RSS "+F(i.rss_bytes/1048576)+" MiB":""} · 开机自启${i.autostart?"开":"关"}`,"mt"));if(i.last_error)info.append(E("div",i.last_error,"err"));const btns=E("div",null,"rw mt9"),sb=(t,op,c)=>B(t,()=>slotPost(op,{}),c);if(i.running){L.timer=setTimeout(refreshSlot,8000);btns.append(sb("停止","stop"))}else if(avail)btns.append(sb("启动","start","p"));btns.append(B("配置",()=>slotConfig(i)));if(i.run_script&&avail)btns.append(B("编辑脚本",()=>{L.sid=i.id;V("scn",i.name||"");V("scf",i.config_file||"config.conf");V("scr",i.run_script);V("scs",i.stop_script||"");V("scc",i.config_raw||"");$("sca").checked=!!i.autostart;$("sscr").open=true;$("sscr").scrollIntoView({behavior:"smooth",block:"nearest"})}));btns.append(B("日志",async()=>{try{const r=await slotAPI("logs");edit.textContent="";edit.append(E("pre",r.logs||"（暂无日志输出）","mt"))}catch(e){err.textContent=e.message}}));if(i.rollback_available)btns.append(B("回退 "+i.previous_version,()=>{if(confirm("回退到 "+i.previous_version+"？"))slotPost("rollback",{})}));btns.append(B("卸载",()=>{if(confirm("卸载并清空插件数据？"))slotPost("remove",{})},"d"));info.append(btns)}
function slotConfig(i){const cf=i.config_file||"main.json",isJ=/\.json$/i.test(cf);edit.textContent="";const f=E("form"),ta=E("textarea"),auto=E("input"),lb=E("label","开机自启");ta.rows=6;ta.value=i.config_raw||(isJ?"{}":"");auto.type="checkbox";auto.checked=!!i.autostart;lb.prepend(auto);const save=E("button","保存配置","p");save.type="submit";f.append(E("label","配置"+(isJ?" JSON":"文本")+" ("+cf+")"),ta,lb,save,B("取消",()=>edit.textContent=""));f.onsubmit=e=>{e.preventDefault();slotPost("config",{config_raw:ta.value,autostart:auto.checked})};edit.append(f)}
$("srefresh").onclick=()=>{err.textContent="";refreshSlot()};
api("/api/auth/status").then(d=>{if(d.authenticated)showM();else showA(d.password_set)}).catch(e=>msg(e.message,1));
})();
